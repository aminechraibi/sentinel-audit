package com.example.domain.ioc

import com.example.domain.model.FindingSeverity
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

@Serializable
enum class IocType(val label: String) {
  PACKAGE_NAME("Package ID"),
  FILE_SHA256("APK SHA-256"),
  CERT_SHA256("Signing Cert SHA-256"),
  DOMAIN("Network Domain"),
  IP_ADDRESS("IP Address"),
  PROCESS_NAME("Process / Binary")
}

@Serializable
data class IocIndicator(
  val id: String,
  val type: IocType,
  val value: String,
  val family: String,
  val severity: FindingSeverity,
  val source: String,
  val description: String,
  val isBundled: Boolean = true
)

/**
 * Clean-room parser for MVT-compatible STIX2 bundles (.stix2 / .json) and simplified JSON IOC lists.
 * References the public STIX2 specification used by mvt-project/mvt-indicators without copying MVT code.
 */
object Stix2Parser {

  private val json = Json { ignoreUnknownKeys = true; isLenient = true }

  private val packagePatternRegex = Regex("""\[(?:android-app|app):package_name\s*=\s*'([^']+)'\]""", RegexOption.IGNORE_CASE)
  private val sha256PatternRegex = Regex("""\[file:hashes\.'SHA-256'\s*=\s*'([a-fA-F0-9]{64})'\]""", RegexOption.IGNORE_CASE)
  private val certSha256PatternRegex = Regex("""\[x509-certificate:hashes\.'SHA-256'\s*=\s*'([a-fA-F0-9]{64})'\]""", RegexOption.IGNORE_CASE)
  private val domainPatternRegex = Regex("""\[domain-name:value\s*=\s*'([^']+)'\]""", RegexOption.IGNORE_CASE)
  private val ipv4PatternRegex = Regex("""\[ipv4-addr:value\s*=\s*'([^']+)'\]""", RegexOption.IGNORE_CASE)
  private val processPatternRegex = Regex("""\[process:name\s*=\s*'([^']+)'\]""", RegexOption.IGNORE_CASE)

  fun parse(rawContent: String, sourceLabel: String): List<IocIndicator> {
    val trimmed = rawContent.trim()
    if (trimmed.isEmpty()) return emptyList()

    val element = runCatching { json.parseToJsonElement(trimmed) }.getOrNull() ?: return emptyList()
    val results = mutableListOf<IocIndicator>()
    when (element) {
      is JsonObject -> {
        val objects = element["objects"] as? JsonArray
        val indicators = element["indicators"] as? JsonArray
        if (objects != null) {
          parseStixObjects(objects, sourceLabel, results)
        } else if (indicators != null) {
          parseSimpleArray(indicators, sourceLabel, results)
        } else if (element.containsKey("packages") || element.containsKey("domains") || element.containsKey("sha256")) {
          parseFlatObject(element, sourceLabel, results)
        }
      }
      is JsonArray -> parseSimpleArray(element, sourceLabel, results)
      else -> Unit
    }
    return results.distinctBy { "${it.type}:${it.value.lowercase()}" }
  }

  private fun JsonObject.str(key: String, default: String = ""): String =
    (this[key] as? JsonPrimitive)?.contentOrNull ?: default

  private fun parseStixObjects(objects: JsonArray, sourceLabel: String, out: MutableList<IocIndicator>) {
    objects.forEachIndexed { i, el ->
      val obj = el as? JsonObject ?: return@forEachIndexed
      if (obj.str("type") != "indicator") return@forEachIndexed
      val pattern = obj.str("pattern")
      if (pattern.isBlank()) return@forEachIndexed
      val name = obj.str("name").ifBlank { "Spyware Indicator" }
      val desc = obj.str("description").ifBlank { "Imported STIX2 indicator ($name)" }
      val baseId = obj.str("id").ifBlank { "stix_${i}_${pattern.hashCode()}" }

      extractAllMatches(packagePatternRegex, pattern).forEachIndexed { idx, pkg ->
        out += IocIndicator(
          id = "${baseId}_pkg_$idx",
          type = IocType.PACKAGE_NAME,
          value = pkg.trim(),
          family = name,
          severity = FindingSeverity.CRITICAL,
          source = sourceLabel,
          description = desc,
          isBundled = false
        )
      }
      extractAllMatches(sha256PatternRegex, pattern).forEachIndexed { idx, hash ->
        out += IocIndicator(
          id = "${baseId}_sha_$idx",
          type = IocType.FILE_SHA256,
          value = hash.lowercase(),
          family = name,
          severity = FindingSeverity.CRITICAL,
          source = sourceLabel,
          description = desc,
          isBundled = false
        )
      }
      extractAllMatches(certSha256PatternRegex, pattern).forEachIndexed { idx, hash ->
        out += IocIndicator(
          id = "${baseId}_cert_$idx",
          type = IocType.CERT_SHA256,
          value = hash.lowercase(),
          family = name,
          severity = FindingSeverity.CRITICAL,
          source = sourceLabel,
          description = desc,
          isBundled = false
        )
      }
      extractAllMatches(domainPatternRegex, pattern).forEachIndexed { idx, domain ->
        out += IocIndicator(
          id = "${baseId}_dom_$idx",
          type = IocType.DOMAIN,
          value = domain.lowercase(),
          family = name,
          severity = FindingSeverity.HIGH,
          source = sourceLabel,
          description = desc,
          isBundled = false
        )
      }
      extractAllMatches(ipv4PatternRegex, pattern).forEachIndexed { idx, ip ->
        out += IocIndicator(
          id = "${baseId}_ip_$idx",
          type = IocType.IP_ADDRESS,
          value = ip.trim(),
          family = name,
          severity = FindingSeverity.HIGH,
          source = sourceLabel,
          description = desc,
          isBundled = false
        )
      }
      extractAllMatches(processPatternRegex, pattern).forEachIndexed { idx, proc ->
        out += IocIndicator(
          id = "${baseId}_proc_$idx",
          type = IocType.PROCESS_NAME,
          value = proc.trim(),
          family = name,
          severity = FindingSeverity.HIGH,
          source = sourceLabel,
          description = desc,
          isBundled = false
        )
      }
    }
  }

  private fun parseSimpleArray(arr: JsonArray, sourceLabel: String, out: MutableList<IocIndicator>) {
    arr.forEachIndexed { i, el ->
      val item = el as? JsonObject ?: return@forEachIndexed
      val typeStr = item.str("type").uppercase()
      val value = item.str("value").trim()
      if (value.isEmpty()) return@forEachIndexed
      val type = runCatching { IocType.valueOf(typeStr) }.getOrNull() ?: when {
        typeStr.contains("PACKAGE") -> IocType.PACKAGE_NAME
        typeStr.contains("CERT") -> IocType.CERT_SHA256
        typeStr.contains("SHA") || typeStr.contains("HASH") -> IocType.FILE_SHA256
        typeStr.contains("DOMAIN") -> IocType.DOMAIN
        typeStr.contains("IP") -> IocType.IP_ADDRESS
        else -> IocType.PROCESS_NAME
      }
      val severityStr = item.str("severity", "HIGH").uppercase()
      val severity = runCatching { FindingSeverity.valueOf(severityStr) }.getOrDefault(FindingSeverity.HIGH)
      out += IocIndicator(
        id = item.str("id").ifBlank { "json_${i}_${value.hashCode()}" },
        type = type,
        value = if (type == IocType.FILE_SHA256 || type == IocType.CERT_SHA256 || type == IocType.DOMAIN) value.lowercase() else value,
        family = item.str("family").ifBlank { "Custom IOC" },
        severity = severity,
        source = item.str("source").ifBlank { sourceLabel },
        description = item.str("description").ifBlank { "Imported IOC indicator" },
        isBundled = false
      )
    }
  }

  private fun parseFlatObject(root: JsonObject, sourceLabel: String, out: MutableList<IocIndicator>) {
    fun addStringList(key: String, type: IocType, family: String, severity: FindingSeverity) {
      val arr = root[key] as? JsonArray ?: return
      arr.forEachIndexed { i, el ->
        val v = (el as? JsonPrimitive)?.contentOrNull?.trim().orEmpty()
        if (v.isNotEmpty()) {
          out += IocIndicator(
            id = "flat_${key}_$i",
            type = type,
            value = if (type == IocType.FILE_SHA256 || type == IocType.DOMAIN) v.lowercase() else v,
            family = family,
            severity = severity,
            source = sourceLabel,
            description = "Imported flat IOC entry ($key)",
            isBundled = false
          )
        }
      }
    }
    addStringList("packages", IocType.PACKAGE_NAME, "Imported Package IOC", FindingSeverity.CRITICAL)
    addStringList("sha256", IocType.FILE_SHA256, "Imported Hash IOC", FindingSeverity.CRITICAL)
    addStringList("domains", IocType.DOMAIN, "Imported Domain IOC", FindingSeverity.HIGH)
    addStringList("ips", IocType.IP_ADDRESS, "Imported IP IOC", FindingSeverity.HIGH)
  }

  private fun extractAllMatches(regex: Regex, input: String): List<String> =
    regex.findAll(input).mapNotNull { it.groupValues.getOrNull(1) }.toList()
}

/**
 * Offline curated spyware & stalkerware IOC database inspired by public threat research
 * (Amnesty Security Lab MVT indicators, Citizen Lab, EFF Stalkerware Coalition, and AOSP test-keys).
 */
object BundledIocCatalog {

  val indicators: List<IocIndicator> = listOf(
    // Commercial / Nation-State Spyware & Stalkerware Package Identifiers
    IocIndicator(
      id = "ioc_pkg_chrysaor",
      type = IocType.PACKAGE_NAME,
      value = "com.network.android",
      family = "Chrysaor / Pegasus-Android",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Threat Intel (Public Research)",
      description = "Package identifier associated with Chrysaor spyware campaigns."
    ),
    IocIndicator(
      id = "ioc_pkg_finspy",
      type = IocType.PACKAGE_NAME,
      value = "org.system.update.service",
      family = "FinSpy / FinFisher",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Threat Intel (Public Research)",
      description = "Impersonated system update package name linked to FinSpy implants."
    ),
    IocIndicator(
      id = "ioc_pkg_predator_cytrox",
      type = IocType.PACKAGE_NAME,
      value = "com.android.system.security.patch",
      family = "Predator / Alien",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Threat Intel (Public Research)",
      description = "Stealth package identifier linked to commercial mercenary spyware loaders."
    ),
    IocIndicator(
      id = "ioc_pkg_exodus",
      type = IocType.PACKAGE_NAME,
      value = "it.esurvey.android",
      family = "Exodus Spyware",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Threat Intel (Public Research)",
      description = "Package identifier associated with eSurv / Exodus Android spyware."
    ),
    IocIndicator(
      id = "ioc_pkg_cerberus_stalker",
      type = IocType.PACKAGE_NAME,
      value = "com.lsdroid.cerberus",
      family = "Cerberus / Hidden Client",
      severity = FindingSeverity.HIGH,
      source = "Bundled Stalkerware Intel",
      description = "Remote administration / anti-theft package frequently abused for covert tracking when hidden."
    ),
    IocIndicator(
      id = "ioc_pkg_cerberus_disguised",
      type = IocType.PACKAGE_NAME,
      value = "com.lsdroid.cerberuss",
      family = "Cerberus Disguised",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Stalkerware Intel",
      description = "Disguised Cerberus client variant designed to evade casual inspection."
    ),
    IocIndicator(
      id = "ioc_pkg_mspy_core",
      type = IocType.PACKAGE_NAME,
      value = "com.mspy.android",
      family = "mSpy Stalkerware",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Stalkerware Intel",
      description = "Commercial stalkerware client capable of silent call/SMS/location exfiltration."
    ),
    IocIndicator(
      id = "ioc_pkg_mspy_sys",
      type = IocType.PACKAGE_NAME,
      value = "com.android.core.mservice",
      family = "mSpy / Update Service",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Stalkerware Intel",
      description = "Disguised monitoring package identifier used by stalkerware."
    ),
    IocIndicator(
      id = "ioc_pkg_flexispy",
      type = IocType.PACKAGE_NAME,
      value = "com.vvt.android.daemon",
      family = "FlexiSPY",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Stalkerware Intel",
      description = "Known FlexiSPY Android daemon package identifier."
    ),
    IocIndicator(
      id = "ioc_pkg_flexispy_sync",
      type = IocType.PACKAGE_NAME,
      value = "com.fx.android.sync",
      family = "FlexiSPY",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Stalkerware Intel",
      description = "FlexiSPY sync service package identifier."
    ),
    IocIndicator(
      id = "ioc_pkg_hoverwatch",
      type = IocType.PACKAGE_NAME,
      value = "com.refog.android",
      family = "Hoverwatch / Refog",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Stalkerware Intel",
      description = "Hoverwatch stealth monitoring package."
    ),
    IocIndicator(
      id = "ioc_pkg_thetruthspy",
      type = IocType.PACKAGE_NAME,
      value = "com.ispyoo.android",
      family = "TheTruthSpy / iSpyoo",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Stalkerware Intel",
      description = "Commercial stalkerware family linked to data exfiltration."
    ),
    IocIndicator(
      id = "ioc_pkg_xnspy",
      type = IocType.PACKAGE_NAME,
      value = "com.xnspy.android",
      family = "XNSPY",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Stalkerware Intel",
      description = "Commercial stealth monitoring client."
    ),
    IocIndicator(
      id = "ioc_pkg_spyzie",
      type = IocType.PACKAGE_NAME,
      value = "com.spyzie.android",
      family = "Spyzie",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Stalkerware Intel",
      description = "Spyzie monitoring package."
    ),
    IocIndicator(
      id = "ioc_pkg_cocospy",
      type = IocType.PACKAGE_NAME,
      value = "com.cocospy.android",
      family = "Cocospy / Spyic",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Stalkerware Intel",
      description = "Cocospy stealth monitoring package."
    ),
    IocIndicator(
      id = "ioc_pkg_letmespy",
      type = IocType.PACKAGE_NAME,
      value = "com.letmespy.android",
      family = "LetMeSpy",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Stalkerware Intel",
      description = "LetMeSpy stalkerware package."
    ),
    IocIndicator(
      id = "ioc_pkg_ahmyth",
      type = IocType.PACKAGE_NAME,
      value = "ahmyth.mine.king.ahmyth",
      family = "AhMyth RAT",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Threat Intel",
      description = "Open-source Android Remote Access Trojan frequently bundled into trojanized APKs."
    ),
    IocIndicator(
      id = "ioc_pkg_spynote",
      type = IocType.PACKAGE_NAME,
      value = "com.spynote.android",
      family = "SpyNote / CypherRAT",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Threat Intel",
      description = "Android banking & surveillance RAT family."
    ),
    // Known AOSP public testkey SHA-256 certificate fingerprint (should never sign production user apps)
    IocIndicator(
      id = "ioc_cert_aosp_testkey",
      type = IocType.CERT_SHA256,
      value = "a40da80a59d170caa950cf15c18c454d47a39b26989d8b640ecd745ba71bf5dc",
      family = "AOSP Public Test-Key",
      severity = FindingSeverity.HIGH,
      source = "AOSP Signing Policy",
      description = "Signed with publicly leaked AOSP debug/testkey certificate; allows signature spoofing or unofficial builds."
    ),
    // Sample Known Spyware / Stalkerware Process & Network Indicators
    IocIndicator(
      id = "ioc_proc_chrysaor",
      type = IocType.PROCESS_NAME,
      value = "kworker_sec",
      family = "Suspected Stealth Daemon",
      severity = FindingSeverity.HIGH,
      source = "Bundled Threat Intel",
      description = "Suspicious userspace process name mimicking kernel worker threads."
    ),
    IocIndicator(
      id = "ioc_dom_thetruthspy",
      type = IocType.DOMAIN,
      value = "thetruthspy.com",
      family = "TheTruthSpy C2",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Stalkerware Intel",
      description = "Known stalkerware command & control domain."
    ),
    IocIndicator(
      id = "ioc_dom_mspy",
      type = IocType.DOMAIN,
      value = "mspyonline.com",
      family = "mSpy Telemetry",
      severity = FindingSeverity.CRITICAL,
      source = "Bundled Stalkerware Intel",
      description = "Known stalkerware telemetry domain."
    )
  )
}
