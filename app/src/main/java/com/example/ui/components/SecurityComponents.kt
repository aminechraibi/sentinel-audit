package com.example.ui.components

import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.spring
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material.icons.outlined.WarningAmber
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.example.R
import com.example.domain.model.AppClassification
import com.example.domain.model.CapabilityReportItem
import com.example.domain.model.CapabilityStatus
import com.example.domain.model.FindingSeverity
import com.example.domain.model.PrivilegeBackend
import com.example.ui.theme.RiskCritical
import com.example.ui.theme.RiskCriticalContainer
import com.example.ui.theme.RiskCriticalLight
import com.example.ui.theme.RiskCriticalLightContainer
import com.example.ui.theme.RiskHigh
import com.example.ui.theme.RiskHighContainer
import com.example.ui.theme.RiskHighLight
import com.example.ui.theme.RiskHighLightContainer
import com.example.ui.theme.RiskInfo
import com.example.ui.theme.RiskInfoContainer
import com.example.ui.theme.RiskInfoLight
import com.example.ui.theme.RiskInfoLightContainer
import com.example.ui.theme.RiskLow
import com.example.ui.theme.RiskLowContainer
import com.example.ui.theme.RiskLowLight
import com.example.ui.theme.RiskLowLightContainer
import com.example.ui.theme.RiskMedium
import com.example.ui.theme.RiskMediumContainer
import com.example.ui.theme.RiskMediumLight
import com.example.ui.theme.RiskMediumLightContainer

@Composable
fun isDarkPalette(): Boolean = MaterialTheme.colorScheme.background.luminance() < 0.5f

@Composable
fun semanticInfoColor(): Color = if (isDarkPalette()) RiskInfo else RiskInfoLight

@Composable
fun semanticMediumColor(): Color = if (isDarkPalette()) RiskMedium else RiskMediumLight

@Composable
fun semanticHighColor(): Color = if (isDarkPalette()) RiskHigh else RiskHighLight

@Composable
fun severityColors(severity: FindingSeverity): Pair<Color, Color> {
  val dark = isDarkPalette()
  return when (severity) {
    FindingSeverity.CRITICAL -> if (dark) RiskCritical to RiskCriticalContainer else RiskCriticalLight to RiskCriticalLightContainer
    FindingSeverity.HIGH -> if (dark) RiskHigh to RiskHighContainer else RiskHighLight to RiskHighLightContainer
    FindingSeverity.MEDIUM -> if (dark) RiskMedium to RiskMediumContainer else RiskMediumLight to RiskMediumLightContainer
    FindingSeverity.LOW -> if (dark) RiskLow to RiskLowContainer else RiskLowLight to RiskLowLightContainer
    FindingSeverity.INFO -> if (dark) RiskInfo to RiskInfoContainer else RiskInfoLight to RiskInfoLightContainer
  }
}

@Composable
fun SeverityBadge(
  severity: FindingSeverity,
  modifier: Modifier = Modifier
) {
  val (fg, bg) = severityColors(severity)
  Box(
    modifier = modifier
      .clip(RoundedCornerShape(999.dp))
      .background(bg)
      .border(1.dp, fg.copy(alpha = 0.45f), RoundedCornerShape(999.dp))
      .padding(horizontal = 10.dp, vertical = 4.dp)
  ) {
    Text(
      text = severity.label.uppercase(),
      style = MaterialTheme.typography.labelSmall,
      color = fg,
      fontWeight = FontWeight.Bold
    )
  }
}

@Composable
fun classificationColors(classification: AppClassification): Pair<Color, Color> {
  val dark = isDarkPalette()
  return when (classification) {
    AppClassification.MALICIOUS -> if (dark) RiskCritical to RiskCriticalContainer else RiskCriticalLight to RiskCriticalLightContainer
    AppClassification.SUSPICIOUS -> if (dark) RiskHigh to RiskHighContainer else RiskHighLight to RiskHighLightContainer
    AppClassification.UNKNOWN -> if (dark) RiskMedium to RiskMediumContainer else RiskMediumLight to RiskMediumLightContainer
    AppClassification.UNVERIFIED -> if (dark) RiskLow to RiskLowContainer else RiskLowLight to RiskLowLightContainer
    AppClassification.VERIFIED_CLEAN -> if (dark) RiskInfo to RiskInfoContainer else RiskInfoLight to RiskInfoLightContainer
  }
}

@Composable
fun AppClassificationBadge(
  classification: AppClassification,
  modifier: Modifier = Modifier
) {
  val (fg, bg) = classificationColors(classification)
  Box(
    modifier = modifier
      .clip(RoundedCornerShape(999.dp))
      .background(bg)
      .border(1.dp, fg.copy(alpha = 0.45f), RoundedCornerShape(999.dp))
      .padding(horizontal = 9.dp, vertical = 3.dp)
  ) {
    Text(
      text = classification.label.uppercase(),
      style = MaterialTheme.typography.labelSmall,
      color = fg,
      fontWeight = FontWeight.SemiBold
    )
  }
}

@Composable
fun BackendBadge(
  backend: PrivilegeBackend,
  isConnected: Boolean,
  modifier: Modifier = Modifier
) {
  val dotColor = if (isConnected) semanticInfoColor() else MaterialTheme.colorScheme.onSurfaceVariant
  Surface(
    shape = RoundedCornerShape(999.dp),
    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.85f),
    modifier = modifier
  ) {
    Row(
      verticalAlignment = Alignment.CenterVertically,
      modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
    ) {
      Box(
        modifier = Modifier
          .size(8.dp)
          .clip(CircleShape)
          .background(dotColor)
      )
      Spacer(modifier = Modifier.width(6.dp))
      Text(
        text = backend.badge,
        style = MaterialTheme.typography.labelMedium,
        color = MaterialTheme.colorScheme.onSurface
      )
    }
  }
}

@Composable
fun RiskPostureGauge(
  riskScore: Int,
  severity: FindingSeverity,
  modifier: Modifier = Modifier
) {
  val (fg, _) = severityColors(severity)
  val animatedFraction by animateFloatAsState(
    targetValue = (riskScore.coerceIn(0, 100) / 100f),
    animationSpec = spring(stiffness = Spring.StiffnessLow),
    label = "risk_gauge_anim"
  )
  val trackColor = MaterialTheme.colorScheme.outline.copy(alpha = 0.35f)

  Box(
    contentAlignment = Alignment.Center,
    modifier = modifier.size(124.dp)
  ) {
    Canvas(modifier = Modifier.size(118.dp)) {
      val strokeWidth = 11.dp.toPx()
      val pad = strokeWidth / 2f
      val arcSize = Size(size.width - strokeWidth, size.height - strokeWidth)
      drawArc(
        color = trackColor,
        startAngle = 140f,
        sweepAngle = 260f,
        useCenter = false,
        topLeft = Offset(pad, pad),
        size = arcSize,
        style = Stroke(width = strokeWidth, cap = StrokeCap.Round)
      )
      drawArc(
        color = fg,
        startAngle = 140f,
        sweepAngle = (260f * animatedFraction).coerceAtLeast(8f),
        useCenter = false,
        topLeft = Offset(pad, pad),
        size = arcSize,
        style = Stroke(width = strokeWidth, cap = StrokeCap.Round)
      )
    }
    Column(horizontalAlignment = Alignment.CenterHorizontally) {
      Text(
        text = "$riskScore",
        style = MaterialTheme.typography.headlineMedium,
        color = fg,
        fontWeight = FontWeight.Bold
      )
      Text(
        text = "RISK",
        style = MaterialTheme.typography.labelSmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant
      )
    }
  }
}

@Composable
fun CapabilityRow(
  item: CapabilityReportItem,
  onUnlockClick: (() -> Unit)? = null
) {
  val (icon, tint, statusLabel) = when (item.status) {
    CapabilityStatus.SUPPORTED -> Triple(Icons.Outlined.CheckCircle, semanticInfoColor(), "Supported")
    CapabilityStatus.LIMITED_NATIVE -> Triple(Icons.Outlined.WarningAmber, semanticMediumColor(), "Limited (Native)")
    CapabilityStatus.INACCESSIBLE -> Triple(Icons.Outlined.Lock, semanticHighColor(), "Inaccessible")
    CapabilityStatus.UNSUPPORTED -> Triple(Icons.Outlined.ErrorOutline, MaterialTheme.colorScheme.onSurfaceVariant, "Unsupported")
  }
  Surface(
    shape = RoundedCornerShape(14.dp),
    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.55f),
    modifier = Modifier.fillMaxWidth()
  ) {
    Row(
      modifier = Modifier.padding(12.dp),
      verticalAlignment = Alignment.Top
    ) {
      Icon(
        imageVector = icon,
        contentDescription = statusLabel,
        tint = tint,
        modifier = Modifier
          .padding(top = 2.dp)
          .size(20.dp)
      )
      Spacer(modifier = Modifier.width(10.dp))
      Column(modifier = Modifier.weight(1f)) {
        Row(
          verticalAlignment = Alignment.CenterVertically,
          horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
          Text(
            text = item.title,
            style = MaterialTheme.typography.titleSmall,
            modifier = Modifier.weight(1f)
          )
          Text(
            text = item.backendUsed.badge,
            style = MaterialTheme.typography.labelSmall,
            color = MaterialTheme.colorScheme.primary
          )
        }
        Spacer(modifier = Modifier.height(3.dp))
        Text(
          text = item.detail,
          style = MaterialTheme.typography.bodySmall,
          color = MaterialTheme.colorScheme.onSurfaceVariant
        )
        if (item.unlockHint != null && onUnlockClick != null) {
          TextButton(
            onClick = onUnlockClick,
            modifier = Modifier.padding(top = 2.dp)
          ) {
            Icon(
              imageVector = Icons.Outlined.Shield,
              contentDescription = null,
              modifier = Modifier.size(16.dp)
            )
            Spacer(modifier = Modifier.width(6.dp))
            Text(item.unlockHint)
          }
        }
      }
    }
  }
}

@Composable
fun EmptyAuditState(
  title: String,
  message: String,
  modifier: Modifier = Modifier
) {
  Column(
    horizontalAlignment = Alignment.CenterHorizontally,
    modifier = modifier
      .fillMaxWidth()
      .padding(24.dp)
  ) {
    Image(
      painter = painterResource(id = R.drawable.img_empty_vault),
      contentDescription = "Security vault blueprint illustration",
      contentScale = ContentScale.Crop,
      modifier = Modifier
        .fillMaxWidth(0.72f)
        .height(150.dp)
        .clip(RoundedCornerShape(18.dp))
    )
    Spacer(modifier = Modifier.height(16.dp))
    Text(
      text = title,
      style = MaterialTheme.typography.titleMedium,
      textAlign = TextAlign.Center
    )
    Spacer(modifier = Modifier.height(6.dp))
    Text(
      text = message,
      style = MaterialTheme.typography.bodyMedium,
      color = MaterialTheme.colorScheme.onSurfaceVariant,
      textAlign = TextAlign.Center
    )
  }
}
