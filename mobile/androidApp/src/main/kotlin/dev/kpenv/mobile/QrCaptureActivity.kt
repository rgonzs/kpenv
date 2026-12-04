package dev.kpenv.mobile

import android.os.Bundle
import android.view.WindowManager
import com.google.zxing.DecodeHintType
import com.google.zxing.client.android.Intents
import com.journeyapps.barcodescanner.CaptureActivity
import com.journeyapps.barcodescanner.DecoratedBarcodeView
import com.journeyapps.barcodescanner.ScanOptions
import com.journeyapps.barcodescanner.Size
import kotlin.math.min

/** Camera capture stays local; screen/recording protection also covers pairing tokens. */
class QrCaptureActivity : CaptureActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
    }
    override fun initializeContent(): DecoratedBarcodeView {
        val view=super.initializeContent()
        val display=resources.displayMetrics
        val side=(min(display.widthPixels,display.heightPixels)*.85f).toInt()
        view.barcodeView.framingRectSize=Size(side,side)
        return view
    }
}

/** Mixed decoding handles white terminal glyphs on black as well as printed QR. */
internal fun qrScanOptions(): ScanOptions = ScanOptions()
    .setCaptureActivity(QrCaptureActivity::class.java)
    .setDesiredBarcodeFormats(ScanOptions.QR_CODE)
    .setOrientationLocked(false)
    .setPrompt("Encuadra el QR completo, incluido su borde. Ajusta la distancia si no enfoca.")
    .setBeepEnabled(false)
    .setBarcodeImageEnabled(false)
    .addExtra(Intents.Scan.SCAN_TYPE,Intents.Scan.MIXED_SCAN)
    .addExtra(DecodeHintType.TRY_HARDER.name,true)
