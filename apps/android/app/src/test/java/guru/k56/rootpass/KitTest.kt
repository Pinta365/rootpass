package guru.k56.rootpass

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.Store
import guru.k56.rootpass.core.kitBox
import guru.k56.rootpass.core.kitGenerate
import guru.k56.rootpass.core.seedGenerate
import java.io.File

/** [KIT-2], [KIT-4], [ROT-3]: confirming a kit, and a new kit that always rotates the store key. */
class KitTest {
    private fun hostLib() = File(System.getProperty("jna.library.path") ?: "", "librootpass_ffi.so").exists()

    @Test
    fun groupsMustMatch() {
        val k = KitCode("RP1-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GGGG-HHHH-JJJJ-KKKK-MMMM-NNNN-PPPP-QQQQ")
        assertTrue(k.first in 1..7 && k.second in 8..13)
        val groups = k.kit.split("-").drop(1)
        assertTrue(k.matches(" ${groups[k.first - 1].lowercase()} ", groups[k.second - 1]))
        assertFalse(k.matches(groups[k.second - 1], groups[k.first - 1]))
        assertFalse(k.matches("", ""))
    }

    @Test
    fun newKitRotatesAndLocksOutTheOldOne() {
        assumeTrue(hostLib())
        val r = seedGenerate()
        val account = "MSWAQRX4DSKWMQ503P8J2NYWB34Q9BT7VJDDPN9NMX72A2NWJ36G"
        val dev = Device.create(r, ByteArray(32) { 3 }, account)
        val old = kitGenerate()
        val oldBox = kitBox(old, r, account)
        val store = Store.create(account, "Personal", dev, "Phone", false, oldBox, 1_800_000_000)
        val rec = store.putItem(ByteArray(0), """{"v":1,"type":"note","created":1,"modified":1,"fields":{"title":"T"}}""")
        store.commit()
        assertTrue(store.hasKit(oldBox))

        val fresh = kitGenerate()
        val box = kitBox(fresh, r, account)
        val rotated = JSONArray(store.rotate(ByteArray(0), "[$rec]"))
        store.setKit(box, 1_800_000_100)
        val head = store.commit()!!
        assertTrue(store.hasKit(box))
        assertFalse(store.hasKit(oldBox))
        val newRec = rotated.getJSONObject(0).toString()
        val byKit = Store.openWithKit(head, fresh, r, account)
        assertTrue(JSONObject(byKit.read(newRec)).getJSONObject("fields").getString("title") == "T")
        assertTrue(runCatching { Store.openWithKit(head, old, r, account) }.isFailure)
    }
}
