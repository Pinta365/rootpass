package guru.k56.rootpass

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import guru.k56.rootpass.core.CoreException
import guru.k56.rootpass.core.Device
import guru.k56.rootpass.core.Store
import guru.k56.rootpass.core.kitBox
import guru.k56.rootpass.core.kitGenerate
import guru.k56.rootpass.core.seedGenerate

/**
 * The Rust core as packaged in the APK, through JNA on a real Android runtime: the library loads for the device's ABI,
 * and a store round trip, a new kit with rotation ([KIT-4]) and error codes cross the boundary.
 */
@RunWith(AndroidJUnit4::class)
class CoreOnDeviceTest {
    private val account = "MSWAQRX4DSKWMQ503P8J2NYWB34Q9BT7VJDDPN9NMX72A2NWJ36G"

    @Test
    fun storeKitAndErrors() {
        assertEquals("v0", RootcardSession.API_VERSION)
        val r = seedGenerate()
        val dev = Device.create(r, ByteArray(32) { 7 }, account)
        val box = kitBox(kitGenerate(), r, account)
        val store = Store.create(account, "Personal", dev, "Phone", false, box, now())
        val rec = store.putItem(ByteArray(0), """{"v":1,"type":"note","created":1,"modified":1,"fields":{"title":"On device"}}""")
        store.commit()
        val again = Store.open(store.head(), Device.derive(r, ByteArray(32) { 7 }, account, dev.id()))
        assertEquals("On device", JSONObject(again.read(rec)).getJSONObject("fields").getString("title"))

        val fresh = kitGenerate()
        val newBox = kitBox(fresh, r, account)
        val rotated = JSONArray(store.rotate(ByteArray(0), "[$rec]"))
        store.setKit(newBox, now())
        val head = store.commit()!!
        assertTrue(store.hasKit(newBox))
        val byKit = Store.openWithKit(head, fresh, r, account)
        assertTrue(byKit.read(rotated.getJSONObject(0).toString()).contains("On device"))

        val e = runCatching { Store.open("{}", dev) }.exceptionOrNull()
        assertTrue(e is CoreException)
        store.erase()
        assertEquals("closed", runCatching { store.head() }.exceptionOrNull()?.message)
    }
}
