package com.example.data.export

import android.content.Context
import android.content.Intent
import androidx.core.content.FileProvider
import com.example.domain.model.FindingSeverity
import com.example.domain.model.ScanReport
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json

object ReportExporter {

  private val prettyJson = Json {
    prettyPrint = true
    encodeDefaults = true
  }

  fun toJsonString(report: ScanReport): String = prettyJson.encodeToString(report)

  fun toHtmlString(report: ScanReport): String {
    val df = SimpleDateFormat("yyyy-MM-dd HH:mm:ss z", Locale.US)
    val started = df.format(Date(report.startedAtEpochMs))
    val durationSec = ((report.finishedAtEpochMs - report.startedAtEpochMs) / 1000.0)
    val sys = report.systemIntegrity
    val net = report.networkAndCerts

    val sb = StringBuilder()
    sb.append(
      """
      <!DOCTYPE html>
      <html lang="en">
      <head>
      <meta charset="UTF-8" />
      <meta name="viewport" content="width=device-width, initial-scale=1.0" />
      <title>Sentinel Audit Report — ${esc(report.scanId)}</title>
      <style>
        body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background:#0B1017; color:#E6EDF3; margin:0; padding:24px; line-height:1.5; }
        .container { max-width:980px; margin:0 auto; }
        h1, h2, h3 { color:#F0F6FC; margin-top:24px; }
        .card { background:#121A24; border:1px solid #243040; border-radius:12px; padding:18px; margin-bottom:16px; }
        .grid { display:grid; grid-template-columns:repeat(auto-fit, minmax(180px, 1fr)); gap:12px; }
        .stat { background:#182230; padding:14px; border-radius:8px; }
        .stat-label { font-size:12px; color:#8B949E; text-transform:uppercase; }
        .stat-val { font-size:22px; font-weight:700; margin-top:4px; }
        .badge { display:inline-block; padding:2px 8px; border-radius:999px; font-size:12px; font-weight:600; }
        .CRITICAL { background:#5A1D1D; color:#FCA5A5; }
        .HIGH { background:#5A2D12; color:#FDBA74; }
        .MEDIUM { background:#4D3B12; color:#FDE047; }
        .LOW { background:#163B4D; color:#7DD3FC; }
        .INFO { background:#173B2D; color:#6EE7B7; }
        .suppressed { opacity:0.55; }
        table { width:100%; border-collapse:collapse; margin-top:8px; font-size:13px; }
        th, td { text-align:left; padding:10px 8px; border-bottom:1px solid #243040; vertical-align:top; }
        th { color:#8B949E; font-weight:600; }
        code { font-family:ui-monospace, SFMono-Regular, Menlo, monospace; font-size:12px; color:#22D3EE; word-break:break-all; }
      </style>
      </head>
      <body>
      <div class="container">
        <h1>Sentinel Audit — Forensic Security Report</h1>
        <p>Scan ID: <code>${esc(report.scanId)}</code> &bull; Started: ${esc(started)} &bull; Duration: ${String.format(Locale.US, "%.1fs", durationSec)} &bull; Mode: <strong>${esc(report.mode.label)}</strong> &bull; Backend: <strong>${esc(report.primaryBackend.displayName)}</strong></p>
        <div class="grid">
          <div class="stat"><div class="stat-label">Overall Risk Score</div><div class="stat-val">${report.overallRiskScore} / 100 <span class="badge ${report.overallSeverity.name}">${report.overallSeverity.label}</span></div></div>
          <div class="stat"><div class="stat-label">Packages Audited</div><div class="stat-val">${report.totalPackagesAudited}</div></div>
          <div class="stat"><div class="stat-label">Malicious / Suspicious</div><div class="stat-val">${report.packages.count { it.classification == com.example.domain.model.AppClassification.MALICIOUS }} / ${report.packages.count { it.classification == com.example.domain.model.AppClassification.SUSPICIOUS }}</div></div>
          <div class="stat"><div class="stat-label">Unknown / Unverified</div><div class="stat-val">${report.packages.count { it.classification == com.example.domain.model.AppClassification.UNKNOWN }} / ${report.packages.count { it.classification == com.example.domain.model.AppClassification.UNVERIFIED }}</div></div>
        </div>
        <p><small>Note: Unavailable or unconfigured VirusTotal lookups never classify an application as safe. No API keys or credentials are included in exported reports.</small></p>
      """.trimIndent()
    )

    sb.append("<div class='card'><h2>Findings (${report.findings.size})</h2>")
    if (report.findings.isEmpty()) {
      sb.append("<p>No anomalies or IOC matches detected.</p>")
    } else {
      sb.append("<table><thead><tr><th>Severity</th><th>Finding</th><th>Evidence &amp; Recommendation</th></tr></thead><tbody>")
      for (f in report.findings) {
        val cls = if (f.isFalsePositiveSuppressed) " class='suppressed'" else ""
        sb.append("<tr$cls>")
        sb.append("<td><span class='badge ${f.severity.name}'>${f.severity.label}</span><br/><small>+${f.riskPoints} pts</small></td>")
        sb.append("<td><strong>${esc(f.title)}</strong><br/><code>${esc(f.packageName ?: f.ruleId)}</code><br/>${esc(f.summary)}")
        if (f.isFalsePositiveSuppressed) {
          sb.append("<br/><em>Suppressed (False Positive): ${esc(f.suppressionReason ?: "")}</em>")
        }
        sb.append("</td><td><ul>")
        f.evidence.forEach { ev -> sb.append("<li><strong>${esc(ev.signal)}</strong>: ${esc(ev.detail)}</li>") }
        sb.append("</ul><small><strong>Action:</strong> ${esc(f.recommendation)}</small></td></tr>")
      }
      sb.append("</tbody></table>")
    }
    sb.append("</div>")

    if (sys != null) {
      sb.append(
        """
        <div class="card">
          <h2>System, Firmware &amp; Knox Integrity</h2>
          <table>
            <tr><th>Device</th><td>${esc(sys.deviceModel)} (Android ${esc(sys.androidVersion)} / SDK ${sys.sdkInt})</td></tr>
            <tr><th>Security Patch</th><td>${esc(sys.securityPatch)}</td></tr>
            <tr><th>Build Tags</th><td><code>${esc(sys.buildTags)}</code></td></tr>
            <tr><th>Verified Boot / Flash Lock</th><td>${esc(sys.verifiedBootState ?: "Inaccessible")} / ${esc(sys.flashLocked ?: "Inaccessible")}</td></tr>
            <tr><th>SELinux Mode</th><td>${esc(sys.selinuxMode ?: "Inaccessible without ADB/Shizuku")}</td></tr>
            <tr><th>Samsung Knox / Auto Blocker</th><td>${if (sys.isSamsungDevice) "warranty_bit=${esc(sys.knoxWarrantyBit ?: "Inaccessible")}, AutoBlocker=${esc(sys.samsungAutoBlockerState ?: "Inaccessible")}" else "Non-Samsung device"}</td></tr>
          </table>
        </div>
        """.trimIndent()
      )
    }

    if (net != null) {
      sb.append("<div class='card'><h2>Network, VPN &amp; User CA Certificates</h2>")
      sb.append("<p>Active VPNs: ${net.activeVpns.size} &bull; User CA Certs: ${net.userCaCerts.size} &bull; Private DNS: ${esc(net.privateDnsMode ?: "Unknown")} ${esc(net.privateDnsSpecifier ?: "")} &bull; Proxy: ${esc(net.httpProxy ?: "None")}</p>")
      if (!net.connectionsAccessible) {
        sb.append("<p><em>Socket audit inaccessible: ${esc(net.connectionsInaccessibleReason ?: "")}</em></p>")
      } else {
        sb.append("<p>Captured ${net.activeConnections.size} socket endpoint(s).</p>")
      }
      sb.append("</div>")
    }

    sb.append("<div class='card'><h2>Audit Capability Coverage</h2><table><thead><tr><th>Check</th><th>Status</th><th>Backend</th><th>Detail</th></tr></thead><tbody>")
    for (c in report.capabilities) {
      sb.append("<tr><td>${esc(c.title)}</td><td><strong>${c.status.name}</strong></td><td>${c.backendUsed.badge}</td><td>${esc(c.detail)}</td></tr>")
    }
    sb.append("</tbody></table></div>")

    sb.append("<p><small>Generated locally by Sentinel Audit. Read-only forensic inspection.</small></p></div></body></html>")
    return sb.toString()
  }

  fun createShareIntent(context: Context, report: ScanReport, asHtml: Boolean): Intent {
    val dir = File(context.cacheDir, "reports").apply { mkdirs() }
    val ext = if (asHtml) "html" else "json"
    val mime = if (asHtml) "text/html" else "application/json"
    val file = File(dir, "sentinel_audit_${report.scanId}.$ext")
    val content = if (asHtml) toHtmlString(report) else toJsonString(report)
    file.writeText(content)

    val uri = FileProvider.getUriForFile(context, "${context.packageName}.fileprovider", file)
    return Intent(Intent.ACTION_SEND).apply {
      type = mime
      putExtra(Intent.EXTRA_STREAM, uri)
      putExtra(Intent.EXTRA_SUBJECT, "Sentinel Audit Forensic Report (${report.scanId})")
      addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
    }
  }

  private fun esc(s: String): String = s
    .replace("&", "&amp;")
    .replace("<", "&lt;")
    .replace(">", "&gt;")
    .replace("\"", "&quot;")
    .replace("'", "&#39;")
}
