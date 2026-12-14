package com.example.ui.theme

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

private val DarkColorScheme = darkColorScheme(
  primary = CyanPrimary,
  onPrimary = CyanOnPrimary,
  primaryContainer = CyanContainer,
  onPrimaryContainer = CyanOnContainer,
  secondary = EmeraldSecondary,
  onSecondary = EmeraldOnSecondary,
  secondaryContainer = EmeraldContainer,
  onSecondaryContainer = EmeraldOnContainer,
  tertiary = IndigoTertiary,
  tertiaryContainer = IndigoContainer,
  onTertiaryContainer = IndigoOnContainer,
  background = ObsidianBg,
  onBackground = Color(0xFFE6EDF3),
  surface = ObsidianSurface,
  onSurface = Color(0xFFE6EDF3),
  surfaceVariant = ObsidianSurfaceVariant,
  onSurfaceVariant = Color(0xFF94A3B8),
  surfaceContainerLow = Color(0xFF101720),
  surfaceContainer = ObsidianSurface,
  surfaceContainerHigh = ObsidianSurfaceVariant,
  outline = ObsidianOutline,
  outlineVariant = Color(0xFF1E293B),
  error = RiskCritical,
  onError = Color.White,
  errorContainer = RiskCriticalContainer,
  onErrorContainer = Color(0xFFFCA5A5)
)

private val LightColorScheme = lightColorScheme(
  primary = CyanLightPrimary,
  onPrimary = Color.White,
  primaryContainer = CyanLightContainer,
  onPrimaryContainer = CyanLightOnContainer,
  secondary = Color(0xFF059669),
  onSecondary = Color.White,
  secondaryContainer = Color(0xFFD1FAE5),
  onSecondaryContainer = Color(0xFF064E3B),
  tertiary = Color(0xFF4F46E5),
  tertiaryContainer = Color(0xFFE0E7FF),
  onTertiaryContainer = Color(0xFF1E1B4B),
  background = SlateLightBg,
  onBackground = Color(0xFF0F172A),
  surface = SlateLightSurface,
  onSurface = Color(0xFF0F172A),
  surfaceVariant = SlateLightSurfaceVariant,
  onSurfaceVariant = Color(0xFF475569),
  surfaceContainerLow = Color(0xFFF8FAFC),
  surfaceContainer = Color(0xFFFFFFFF),
  surfaceContainerHigh = Color(0xFFF1F5F9),
  outline = SlateLightOutline,
  outlineVariant = Color(0xFFE2E8F0),
  error = Color(0xFFDC2626),
  onError = Color.White,
  errorContainer = RiskCriticalLightContainer,
  onErrorContainer = RiskCriticalLight
)

private val AppShapes = Shapes(
  small = RoundedCornerShape(10.dp),
  medium = RoundedCornerShape(16.dp),
  large = RoundedCornerShape(22.dp),
  extraLarge = RoundedCornerShape(28.dp)
)

@Composable
fun SentinelAuditTheme(
  darkTheme: Boolean = false,
  dynamicColor: Boolean = false,
  content: @Composable () -> Unit
) {
  val context = LocalContext.current
  val colorScheme = when {
    dynamicColor && Build.VERSION.SDK_INT >= Build.VERSION_CODES.S -> {
      if (darkTheme) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
    }
    darkTheme -> DarkColorScheme
    else -> LightColorScheme
  }

  MaterialTheme(
    colorScheme = colorScheme,
    typography = Typography,
    shapes = AppShapes,
    content = content
  )
}
