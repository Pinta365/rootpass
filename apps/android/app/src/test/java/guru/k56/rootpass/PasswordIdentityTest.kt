package guru.k56.rootpass

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import guru.k56.rootpass.core.CoreException
import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.Store
import guru.k56.rootpass.core.accountGenerate
import guru.k56.rootpass.core.accountParse
import guru.k56.rootpass.core.enrollmentCode
import guru.k56.rootpass.core.enrollmentMailbox
import guru.k56.rootpass.core.enrollmentOpen
import guru.k56.rootpass.core.kitAuth
import guru.k56.rootpass.core.kitBox
import guru.k56.rootpass.core.kitGenerate
import guru.k56.rootpass.core.passwordCheck
import guru.k56.rootpass.core.seedFromPassword
import guru.k56.rootpass.core.verifyHead
import java.io.File

/**
 * A password identity (SPEC §3.1) through the binding and the app's helpers: the source from the account id ([S1-2]),
 * `R` from the master password ([PW-2]), the kit without retyped groups ([PW-3]), the check of a typed password against
 * the open store ([PW-4]) and, with `ROOTPASS_TEST_SERVER` (a rootpassd with `ROOTPASSD_PASSWORD_ACCOUNTS=1`), the
 * server flows ([SRV-21], [SRV-22], [KIT-5]).
 */
class PasswordIdentityTest {
    private fun hostLib() = File(System.getProperty("jna.library.path") ?: "", "librootpass_ffi.so").exists()

    private val password = "correct horse battery staple"

    @Test
    fun kitOfAPasswordIdentityIsNotRetyped() {
        val kit = "RP1-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-JJJJ-KKKK-MMMM-NNNN-PPPP-QQQQ"
        val k = KitCode(kit, "U0123456789ABCDEFGHJKMNPQRR")
        assertFalse(k.check)
        assertTrue(k.matches("", ""))
        assertTrue(k.text.startsWith(kit) && k.text.contains("Account id: U0123456789ABCDEFGHJKMNPQRR"))
        assertTrue(KitCode(kit).check)
        assertEquals(kit, KitCode(kit).text)
        assertTrue(S1.KIT_NOTE.contains("together open everything"))
    }

    @Test
    fun sourceAndTypedPassword() {
        assumeTrue(hostLib())
        val account = accountGenerate()
        assertTrue(S1.isPassword(account))
        assertFalse(S1.isPassword("MSWAQRX4DSKWMQ503P8J2NYWB34Q9BT7VJDDPN9NMX72A2NWJ36G"))
        assertFalse(S1.isPassword("nonsense"))
        assertFalse(S1.isPassword(null))
        assertEquals(account, accountParse(" ${account.lowercase()} "))
        assertEquals("weak_password", runCatching { passwordCheck("short") }.exceptionOrNull()?.message)

        val r = seedFromPassword(password, account)
        assertTrue(r.contentEquals(seedFromPassword(password, account)))
        assertFalse(r.contentEquals(seedFromPassword(password, accountGenerate())))
        val dev = Device.create(r, ByteArray(32) { 1 }, account)
        val store = Store.create(account, "Personal", dev, "Phone", false, kitBox(kitGenerate(), r, account), now())
        assertTrue(JSONObject(store.body()).has("seed")) // [HED-6]: only inside the encrypted body
        assertFalse(store.head().contains(JSONObject(store.body()).getString("seed")))
        assertTrue(S1.typedR(password, account, store).contentEquals(r))
        assertEquals("wrong_password", runCatching { S1.typedR("$password!", account, store) }.exceptionOrNull()?.message)
    }

    @Test
    fun serverFlows() {
        val url = System.getenv("ROOTPASS_TEST_SERVER")
        assumeTrue(hostLib() && !url.isNullOrEmpty())
        Http.loopbackForTests = true
        val account = accountGenerate()
        val r = seedFromPassword(password, account)
        var kit = kitGenerate()
        while (runCatching { kitAuth(kit, r, account) }.isFailure) kit = kitGenerate()

        // The first device creates the identity at the server with its own key ([SRV-21]) and sets the kit key ([SRV-22]).
        val a = Device.create(r, ByteArray(32) { 1 }, account)
        val store = Store.create(account, "Personal", a, "A", false, kitBox(kit, r, account), now())
        val sid = JSONObject(store.head()).getString("store")
        val apiA = SyncServer(url!!)
        apiA.registerPassword("device", account, a)
        apiA.registerPassword("kit-key", account, a, a.id(), kitAuth(kit, r, account))
        val kvA = MemKv()
        kvA.put("heads", sid, store.head())
        val syncA = Sync(kvA)
        assertEquals("uploaded", syncA.syncStore(apiA, a, account, sid, store, mutableMapOf()) {}.outcome)

        // Another first registration of the same account is refused: only the kit or an approver adds devices.
        val stranger = Device.create(seedFromPassword("another password!", account), ByteArray(32) { 9 }, account)
        val refused = runCatching { SyncServer(url).registerPassword("device", account, stranger) }.exceptionOrNull()
        assertTrue("$refused", refused is HttpError && refused.code == "unauthorized")

        // A second device posts to the open mailbox and cannot sign in until A approves and registers it ([SRV-22]).
        val b = Device.create(r, ByteArray(32) { 2 }, account)
        val apiB = SyncServer(url)
        val t = enrollmentCode()
        val box = b64(enrollmentMailbox(t))
        apiB.call("PUT", "/accounts/$account/mailbox/$box", JSONObject().put("msg", b64(b.enrollmentRequest(t, account, "B", false))).toString())
        val early = runCatching { apiB.login(account, b) }.exceptionOrNull()
        assertTrue("$early", early is HttpError && early.code == "unauthorized")
        val request = unb64(apiA.call("GET", "/mailbox/$box").getString("msg"))
        assertEquals("B", enrollmentOpen(t, account, request))
        assertEquals("B", store.addDevice(t, request, a.id(), now()))
        kvA.put("heads", sid, store.commit()!!)
        apiA.registerPassword("approver", account, a, b.id(), b.authPublic())
        assertEquals("pushed", syncA.syncStore(apiA, a, account, sid, store, mutableMapOf()) {}.outcome)
        apiB.login(account, b)
        val kvB = MemKv()
        assertEquals(1, Setup(kvB).pull(apiB, b, account))

        // [PW-5]: a device set up with another password is refused by the approver.
        val wrong = Device.create(seedFromPassword("another password!", account), ByteArray(32) { 3 }, account)
        val t2 = enrollmentCode()
        val bad = runCatching { store.addDevice(t2, wrong.enrollmentRequest(t2, account, "C", false), a.id(), now()) }.exceptionOrNull()
        assertTrue("$bad", bad is CoreException && bad.message == "seed_changed")

        // Recovery: a new device registers with the kit auth key ([KIT-5]) and opens the server's copy with the kit.
        val c = Device.create(r, ByteArray(32) { 4 }, account)
        val apiC = SyncServer(url)
        assertNotEquals("unauthorized", runCatching { apiC.registerWithKit(account, c, kit, r) }.exceptionOrNull()?.message)
        val copy = apiC.call("GET", "/stores/$sid")
        val head = canon(copy.getJSONObject("head"))
        verifyHead(head, "", canon(copy.getJSONArray("epochs")), account, unb64(sid))
        val opened = Store.openWithKit(head, kit, r.copyOf(), account)
        assertEquals(2, JSONObject(opened.body()).getJSONObject("devices").length())
        val otherKit = runCatching { SyncServer(url).registerWithKit(account, c, kitGenerate(), r) }.exceptionOrNull()
        assertTrue("$otherKit", otherKit is HttpError && otherKit.code == "unauthorized")

        // [CLI-13]: one device has the server delete everything, signed with its own key ([SRV-9]). The other devices
        // are refused from then on, until a device registers the identity again and with it the store's devices.
        apiA.forgetPassword(account, a)
        val gone = runCatching { apiB.login(account, b) }.exceptionOrNull()
        assertTrue("$gone", gone is HttpError && gone.code == "unauthorized")
        val again = SyncServer(url)
        again.registerPassword("device", account, a)
        again.registerPassword("approver", account, a, b.id(), b.authPublic())
        apiB.login(account, b)
        assertEquals("uploaded", Sync(kvA).syncStore(again, a, account, sid, store, mutableMapOf()) {}.outcome)
        again.logout(); apiB.logout(); apiC.logout()
    }

    private class MemKv : Kv {
        private val t = mutableMapOf<String, MutableMap<String, String>>()
        override fun get(table: String, key: String) = t[table]?.get(key)
        override fun put(table: String, key: String, value: String) {
            t.getOrPut(table) { mutableMapOf() }[key] = value
        }
        override fun del(table: String, key: String) {
            t[table]?.remove(key)
        }
        override fun all(table: String): Map<String, String> = t[table]?.toMap() ?: emptyMap()
    }
}
