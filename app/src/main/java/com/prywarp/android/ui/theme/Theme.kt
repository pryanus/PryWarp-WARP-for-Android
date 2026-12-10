package com.prywarp.android.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

object PryColors {
    val Canvas = Color(0xFF18181B)
    val Surface = Color(0xFF232326)
    val SurfaceMuted = Color(0xFF1F1F22)
    val Hover = Color(0xFF303035)
    val InputBg = Color(0xFF1C1C20)
    val Border = Color(0xFF353539)
    val ControlBorder = Color(0xFF46464E)

    val TextPrimary = Color(0xFFF0F0F2)
    val TextMuted = Color(0xFFB4B4BE)
    val TextDim = Color(0xFF8B8B96)

    val Blue = Color(0xFF2B64B7)
    val BlueBorder = Color(0xFF528BDB)
    val TabActiveBg = Color(0xFF303D50)
    val TabActiveBorder = Color(0xFF6785AC)
    val TabActiveText = Color(0xFFF3F6FF)

    val Ok = Color(0xFF69D7AE)
    val Warn = Color(0xFFF5CB72)
    val Err = Color(0xFFFF9CA9)

    val SuccessBg = Color(0xFF1A744F)
    val SuccessBorder = Color(0xFF2FA775)

    val DangerSolidBg = Color(0xFF9C2937)
    val DangerSolidBorder = Color(0xFFD14C5D)
    val DangerOutlineBorder = Color(0xFF68434B)

    val AllModeBg = Color(0xFF1B2823)
    val AllModeBorder = Color(0xFF2F7D5D)
}

private val PryDarkScheme = darkColorScheme(
    primary = PryColors.Blue,
    onPrimary = Color.White,
    background = PryColors.Canvas,
    onBackground = PryColors.TextPrimary,
    surface = PryColors.Surface,
    onSurface = PryColors.TextPrimary,
    surfaceVariant = PryColors.InputBg,
    onSurfaceVariant = PryColors.TextMuted,
    outline = PryColors.Border,
    error = PryColors.Err,
)

private val PryTypography = Typography(
    titleLarge = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 20.sp,
        lineHeight = 24.sp,
        letterSpacing = (-0.3).sp,
        color = PryColors.TextPrimary,
    ),
    titleMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 16.sp,
        lineHeight = 20.sp,
        color = PryColors.TextPrimary,
    ),
    titleSmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.SemiBold,
        fontSize = 15.sp,
        lineHeight = 20.sp,
        color = PryColors.TextPrimary,
    ),
    bodyMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 14.sp,
        lineHeight = 20.sp,
        color = PryColors.TextPrimary,
    ),
    bodySmall = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Normal,
        fontSize = 12.5.sp,
        lineHeight = 17.sp,
        color = PryColors.TextMuted,
    ),
    labelMedium = TextStyle(
        fontFamily = FontFamily.SansSerif,
        fontWeight = FontWeight.Medium,
        fontSize = 13.sp,
        lineHeight = 16.sp,
        color = PryColors.TextPrimary,
    ),
)

@Composable
fun PryWarpTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = PryDarkScheme,
        typography = PryTypography,
        content = content,
    )
}
