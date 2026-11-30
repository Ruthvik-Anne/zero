package ai.zero.app.ui.pairing

import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ExperimentalGetImage
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.NotFoundException
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import ai.zero.app.R
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.math.min

@Composable
fun QrScanner(onDecoded: (String) -> Unit, modifier: Modifier = Modifier) {
    val context = LocalContext.current
    var granted by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED,
        )
    }
    val launcher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) {
        granted = it
    }
    if (!granted) {
        Box(modifier = modifier, contentAlignment = Alignment.Center) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.padding(16.dp),
            ) {
                Text(
                    text = stringResource(R.string.pair_camera_permission),
                    style = MaterialTheme.typography.bodyMedium,
                )
                Button(onClick = { launcher.launch(Manifest.permission.CAMERA) }) {
                    Text(stringResource(R.string.pair_camera_permission_action))
                }
            }
        }
        return
    }

    val lifecycleOwner = LocalLifecycleOwner.current
    val previewView = remember {
        PreviewView(context).apply { scaleType = PreviewView.ScaleType.FILL_CENTER }
    }
    val decoded = remember { AtomicBoolean(false) }

    DisposableEffect(granted, lifecycleOwner) {
        val future = ProcessCameraProvider.getInstance(context)
        val executor = Executors.newSingleThreadExecutor()
        var provider: ProcessCameraProvider? = null
        future.addListener(
            {
                try {
                    val cameraProvider = future.get()
                    provider = cameraProvider
                    val preview = Preview.Builder().build().also {
                        it.setSurfaceProvider(previewView.surfaceProvider)
                    }
                    val analysis = ImageAnalysis.Builder()
                        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                        .build()
                    val main = ContextCompat.getMainExecutor(context)
                    analysis.setAnalyzer(
                        executor,
                        QrAnalyzer { text ->
                            if (decoded.compareAndSet(false, true)) {
                                main.execute { onDecoded(text) }
                            }
                        },
                    )
                    cameraProvider.unbindAll()
                    cameraProvider.bindToLifecycle(
                        lifecycleOwner,
                        CameraSelector.DEFAULT_BACK_CAMERA,
                        preview,
                        analysis,
                    )
                } catch (_: Exception) {
                    // No camera, or the lifecycle ended before binding. The
                    // manual form remains available.
                }
            },
            ContextCompat.getMainExecutor(context),
        )
        onDispose {
            try {
                provider?.unbindAll()
            } catch (_: Exception) {
            }
            executor.shutdownNow()
        }
    }

    AndroidView(
        factory = { previewView },
        modifier = modifier,
    )
}

private class QrAnalyzer(private val onDecoded: (String) -> Unit) : ImageAnalysis.Analyzer {
    private val reader = MultiFormatReader().apply {
        setHints(
            mapOf(
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                DecodeHintType.TRY_HARDER to true,
            ),
        )
    }

    @OptIn(ExperimentalGetImage::class)
    override fun analyze(imageProxy: ImageProxy) {
        try {
            val media = imageProxy.image ?: return
            val width = media.width
            val height = media.height
            if (width <= 0 || height <= 0) return
            val plane = media.planes[0]
            val buffer = plane.buffer
            val rowStride = plane.rowStride
            val pixelStride = plane.pixelStride
            val data = ByteArray(width * height)
            if (pixelStride == 1 && rowStride == width) {
                buffer.get(data, 0, min(buffer.remaining(), data.size))
            } else {
                var offset = 0
                val row = ByteArray(rowStride)
                for (y in 0 until height) {
                    val remaining = buffer.remaining()
                    if (remaining <= 0) break
                    val toRead = min(rowStride, remaining)
                    buffer.get(row, 0, toRead)
                    var source = 0
                    val columns = min(width, toRead / pixelStride)
                    for (x in 0 until columns) {
                        data[offset++] = row[source]
                        source += pixelStride
                    }
                }
            }
            val source = PlanarYUVLuminanceSource(data, width, height, 0, 0, width, height, false)
            val bitmap = BinaryBitmap(HybridBinarizer(source))
            try {
                val result = reader.decodeWithState(bitmap)
                onDecoded(result.text)
            } catch (_: NotFoundException) {
                // This frame has no QR code; the next frame will be tried.
            } finally {
                reader.reset()
            }
        } catch (_: Exception) {
            // A malformed camera frame is dropped silently.
        } finally {
            imageProxy.close()
        }
    }
}

@Composable
fun CameraHint(modifier: Modifier = Modifier) {
    Text(
        text = stringResource(R.string.pair_scan_hint),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = modifier.fillMaxWidth().padding(top = 4.dp),
    )
}

@Composable
fun CameraFrame(onDecoded: (String) -> Unit) {
    QrScanner(
        onDecoded = onDecoded,
        modifier = Modifier
            .fillMaxWidth()
            .height(260.dp),
    )
}
