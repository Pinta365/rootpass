package guru.k56.rootpass

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.BitMatrix
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

/**
 * The enrollment code as a QR code ([ENR-2]): the QR holds exactly the 26 characters the screen shows, nothing else,
 * so scanning it is the same as typing it. The scanner only fills the code field; looking up and approving the request
 * stay the user's taps.
 */
object Qr {
    /** The QR modules for `text`, with a quiet zone of 2. */
    fun matrix(text: String): BitMatrix =
        QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, mapOf(EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M, EncodeHintType.MARGIN to 2))

    /** The enrollment code in a scanned text, or null when it is not one (anything else in a QR code is ignored). */
    fun enrollmentCode(text: String): String? {
        val c = text.trim().replace("-", "").replace(" ", "").uppercase()
        if (c.length != 26 || !c.all { it in CROCKFORD }) return null
        return c
    }

    private const val CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

    /** Read a QR code from the luminance plane of a camera frame. */
    fun read(y: ByteArray, width: Int, height: Int): String? = try {
        val src = PlanarYUVLuminanceSource(y, width, height, 0, 0, width, height, false)
        QRCodeReader().decode(BinaryBitmap(HybridBinarizer(src)), mapOf(DecodeHintType.TRY_HARDER to true)).text
    } catch (_: Exception) {
        null
    }
}

/** The QR code for `text`, dark on white whatever the theme, so any camera reads it. */
@Composable
fun QrCode(text: String, modifier: Modifier = Modifier) {
    val m = remember(text) { Qr.matrix(text) }
    Canvas(modifier.widthIn(max = 240.dp).fillMaxWidth().aspectRatio(1f).clip(RoundedCornerShape(8.dp)).background(Color.White)) {
        val cell = size.width / m.width
        for (y in 0 until m.height) for (x in 0 until m.width) {
            if (m.get(x, y)) drawRect(Color.Black, Offset(x * cell, y * cell), Size(cell + 0.5f, cell + 0.5f))
        }
    }
}

/**
 * The camera, looking for an enrollment code. The camera permission is asked for here, when the user taps Scan; a
 * refusal shows a line and the typed code still works.
 */
@Composable
fun QrScanner(onCode: (String) -> Unit, onCancel: () -> Unit) {
    val context = LocalContext.current
    val owner = LocalLifecycleOwner.current
    var allowed by remember {
        mutableStateOf(ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED)
    }
    var refused by remember { mutableStateOf(false) }
    val ask = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        allowed = ok
        refused = !ok
    }
    LaunchedEffect(Unit) { if (!allowed) ask.launch(Manifest.permission.CAMERA) }
    Column {
        if (allowed) {
            val done = remember { AtomicBoolean(false) }
            val executor = remember { Executors.newSingleThreadExecutor() }
            val view = remember { PreviewView(context) }
            DisposableEffect(Unit) {
                val future = ProcessCameraProvider.getInstance(context)
                future.addListener({
                    val provider = future.get()
                    val preview = Preview.Builder().build().also { it.surfaceProvider = view.surfaceProvider }
                    val analysis = ImageAnalysis.Builder().setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST).build()
                    analysis.setAnalyzer(executor) { image -> analyze(image, done, onCode, view) }
                    provider.unbindAll()
                    provider.bindToLifecycle(owner, CameraSelector.DEFAULT_BACK_CAMERA, preview, analysis)
                }, ContextCompat.getMainExecutor(context))
                onDispose {
                    if (future.isDone) future.get().unbindAll()
                    executor.shutdown()
                }
            }
            AndroidView({ view }, Modifier.fillMaxWidth().aspectRatio(1f).clip(RoundedCornerShape(12.dp)))
            Text("Point the camera at the QR code on the new device.", style = MaterialTheme.typography.bodySmall, modifier = Modifier.padding(top = 6.dp))
        } else if (refused) {
            Text("Rootpass may not use the camera. Type the code instead, or allow the camera in the system settings.")
        }
        OutlinedButton(onClick = onCancel, modifier = Modifier.padding(top = 6.dp)) { Text("Cancel") }
    }
}

private fun analyze(image: ImageProxy, done: AtomicBoolean, onCode: (String) -> Unit, view: PreviewView) {
    image.use {
        if (done.get()) return
        val plane = it.planes[0]
        val buf = plane.buffer
        val width = it.width
        val height = it.height
        val stride = plane.rowStride
        val y = ByteArray(width * height)
        for (row in 0 until height) {
            buf.position(row * stride)
            buf.get(y, row * width, width)
        }
        val code = Qr.read(y, width, height)?.let(Qr::enrollmentCode) ?: return
        if (done.compareAndSet(false, true)) view.post { onCode(code) }
    }
}
