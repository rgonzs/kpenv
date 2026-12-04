package dev.kpenv.mobile

import android.content.pm.ActivityInfo
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.google.zxing.*
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.client.android.Intents
import com.journeyapps.barcodescanner.DefaultDecoderFactory
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class QrScannerTest {
    private val payload="""{"protocol":"kpenv-pair","version":1,"host":"192.168.1.20","port":49152,"pc_spki_sha256":"${"a".repeat(64)}","pairing_token":"${"b".repeat(64)}"}"""

    @Test fun scannerAcceptsDenseNormalInvertedAndRotatedQr() {
        val matrix=MultiFormatWriter().encode(payload,BarcodeFormat.QR_CODE,768,768)
        for(inverted in listOf(false,true)) for(rotated in listOf(false,true)) {
            val pixels=IntArray(matrix.width*matrix.height) { index ->
                val x=index%matrix.width;val y=index/matrix.width
                val dark=if(rotated) matrix[y,matrix.width-1-x] else matrix[x,y]
                if(dark xor inverted) 0xff000000.toInt() else 0xffffffff.toInt()
            }
            val source=RGBLuminanceSource(matrix.width,matrix.height,pixels)
            val decoder=DefaultDecoderFactory(listOf(BarcodeFormat.QR_CODE),
                mapOf(DecodeHintType.TRY_HARDER to true),"UTF-8",Intents.Scan.MIXED_SCAN).createDecoder(emptyMap<DecodeHintType,Any>())
            // MixedDecoder alternates polarity between camera frames.
            val result=decoder.decode(source) ?: decoder.decode(source)
            assertEquals("inverted=$inverted rotated=$rotated",payload,result?.text)
        }
    }
    @Test fun terminalInvertedQrReproducesTheOldNormalDecoderFailure() {
        val matrix=MultiFormatWriter().encode(payload,BarcodeFormat.QR_CODE,768,768)
        val pixels=IntArray(matrix.width*matrix.height) { i -> if(matrix[i%matrix.width,i/matrix.width]) 0xffffffff.toInt() else 0xff000000.toInt() }
        val source=RGBLuminanceSource(matrix.width,matrix.height,pixels)
        val reader=MultiFormatReader().apply {setHints(mapOf(DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE)))}
        val result=runCatching {reader.decodeWithState(BinaryBitmap(HybridBinarizer(source)))}.getOrNull()
        assertNull("Old normal-only mode unexpectedly accepted the inverted fixture",result)
    }
    @Test fun cameraPreviewStartsWithTheActualScannerActivity() {
        val instrumentation=InstrumentationRegistry.getInstrumentation()
        val context=instrumentation.targetContext
        instrumentation.uiAutomation.grantRuntimePermission(context.packageName,android.Manifest.permission.CAMERA)
        val started=java.util.concurrent.CountDownLatch(1)
        val cameraError=java.util.concurrent.atomic.AtomicReference<String?>(null)
        androidx.test.core.app.ActivityScenario.launch<QrCaptureActivity>(qrScanOptions().createScanIntent(context)).use { scenario ->
            scenario.onActivity { activity ->
                val view=activity.findViewById<com.journeyapps.barcodescanner.DecoratedBarcodeView>(com.google.zxing.client.android.R.id.zxing_barcode_scanner).barcodeView
                view.addStateListener(object : com.journeyapps.barcodescanner.CameraPreview.StateListener {
                    override fun previewSized() {}
                    override fun previewStarted() { started.countDown() }
                    override fun previewStopped() {}
                    override fun cameraError(error: Exception) {cameraError.set(error.javaClass.simpleName);started.countDown()}
                    override fun cameraClosed() {}
                })
                if(view.isPreviewActive) started.countDown()
            }
            assertTrue("Camera preview did not start",started.await(15,java.util.concurrent.TimeUnit.SECONDS))
            assertNull("Camera reported an error",cameraError.get())
        }
    }
    @Test fun scanIntentUsesMixedDecoderAndSensorOrientation() {
        val context=InstrumentationRegistry.getInstrumentation().targetContext
        val intent=qrScanOptions().createScanIntent(context)
        assertEquals(QrCaptureActivity::class.java.name,intent.component!!.className)
        assertFalse(intent.getBooleanExtra(Intents.Scan.ORIENTATION_LOCKED,true))
        assertEquals(Intents.Scan.MIXED_SCAN,intent.getIntExtra(Intents.Scan.SCAN_TYPE,-1))
        val activity=context.packageManager.getActivityInfo(intent.component!!,0)
        assertEquals(ActivityInfo.SCREEN_ORIENTATION_FULL_SENSOR,activity.screenOrientation)
    }
}
