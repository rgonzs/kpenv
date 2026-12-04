package dev.kpenv.mobile

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.runtime.SideEffect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.unit.dp
import androidx.core.view.WindowCompat
import android.app.Activity

// Core palette from https://brand.dropbox.com/color; blue tints support UI states.
private val DayColors = lightColorScheme(
    primary = Color(0xFF0061FE), onPrimary = Color.White,
    primaryContainer = Color(0xFFF7F5F2), onPrimaryContainer = Color(0xFF1E1919),
    secondary = Color(0xFF0061FE), onSecondary = Color.White,
    secondaryContainer = Color(0xFFEAF1FF), onSecondaryContainer = Color(0xFF004DC8),
    background = Color.White, onBackground = Color(0xFF1E1919),
    surface = Color.White, onSurface = Color(0xFF1E1919),
    surfaceVariant = Color(0xFFF7F5F2), onSurfaceVariant = Color(0xFF615B58),
    surfaceContainer = Color(0xFFF7F5F2), surfaceContainerLow = Color(0xFFFAF9F7),
    surfaceContainerHigh = Color(0xFFF0EEEB), surfaceContainerHighest = Color(0xFFE9E6E2),
    surfaceTint = Color(0xFF0061FE), inverseSurface = Color(0xFF1E1919),
    inverseOnSurface = Color.White, inversePrimary = Color(0xFFABC9FF),
    outline = Color(0xFF827C78), outlineVariant = Color(0xFFE5E2DE)
)
private val NightColors = darkColorScheme(
    primary = Color(0xFF91BAFF), onPrimary = Color(0xFF002D78),
    primaryContainer = Color(0xFF292524), onPrimaryContainer = Color(0xFFF7F5F2),
    secondary = Color(0xFF91BAFF), onSecondary = Color(0xFF002D78),
    secondaryContainer = Color(0xFF172F54), onSecondaryContainer = Color(0xFFABC9FF),
    background = Color(0xFF171414), onBackground = Color(0xFFF7F5F2),
    surface = Color(0xFF1E1919), onSurface = Color(0xFFF7F5F2),
    surfaceVariant = Color(0xFF302B29), onSurfaceVariant = Color(0xFFC5BFB9),
    surfaceContainer = Color(0xFF292524), surfaceContainerLow = Color(0xFF211D1B),
    surfaceContainerHigh = Color(0xFF332E2B), surfaceContainerHighest = Color(0xFF3E3835),
    surfaceTint = Color(0xFF91BAFF), inverseSurface = Color(0xFFF7F5F2),
    inverseOnSurface = Color(0xFF1E1919), inversePrimary = Color(0xFF0061FE),
    outline = Color(0xFFA19A94), outlineVariant = Color(0xFF48413D)
)

@Composable
internal fun KpenvTheme(dark: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    val view = LocalView.current
    SideEffect {
        (view.context as? Activity)?.let {
            WindowCompat.getInsetsController(it.window, view).apply {
                isAppearanceLightStatusBars = !dark
                isAppearanceLightNavigationBars = !dark
            }
        }
    }
    MaterialTheme(
        colorScheme = if (dark) NightColors else DayColors,
        shapes = Shapes(
            extraSmall = RoundedCornerShape(2.dp), small = RoundedCornerShape(4.dp),
            medium = RoundedCornerShape(6.dp), large = RoundedCornerShape(8.dp),
            extraLarge = RoundedCornerShape(12.dp)
        ),
        content = content
    )
}
