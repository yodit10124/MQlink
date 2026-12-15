package com.uty.warpmasque

import android.Manifest
import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import mqlinkcore.Mqlinkcore
import java.io.File

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        Mqlinkcore.setLogger { message -> AppLog.add(message) }
        if (Build.VERSION.SDK_INT >= 33 &&
            checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), 1)
        }
        setContent {
            WarpTheme {
                WarpScreen()
            }
        }
    }
}

private val BrandOrange = Color(0xFFF6821F)

@Composable
private fun WarpTheme(content: @Composable () -> Unit) {
    val context = LocalContext.current
    val dark = isSystemInDarkTheme()
    val scheme = when {
        Build.VERSION.SDK_INT >= 31 && dark -> dynamicDarkColorScheme(context)
        Build.VERSION.SDK_INT >= 31 -> dynamicLightColorScheme(context)
        dark -> darkColorScheme()
        else -> lightColorScheme()
    }.copy(primary = BrandOrange)
    MaterialTheme(colorScheme = scheme, content = content)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun WarpScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val prefs = remember {
        context.getSharedPreferences(MQlinkVpnService.PREFS, Activity.MODE_PRIVATE)
    }
    val configFile = remember { File(context.filesDir, "config.json") }

    var transport by remember {
        mutableStateOf(prefs.getString(MQlinkVpnService.KEY_TRANSPORT, "h2") ?: "h2")
    }
    var ipVersion by remember {
        mutableStateOf(prefs.getInt(MQlinkVpnService.KEY_IP_VERSION, 4))
    }
    var registered by remember { mutableStateOf(false) }
    var running by remember { mutableStateOf(false) }
    var connected by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var statusText by remember { mutableStateOf("尚未注册") }
    var logText by remember { mutableStateOf("") }
    var licenseInput by remember { mutableStateOf("") }
    var showReregister by remember { mutableStateOf(false) }

    fun refresh() {
        running = Mqlinkcore.isRunning()
        connected = Mqlinkcore.isConnected()
        logText = AppLog.text()
        if (!configFile.exists()) {
            registered = false
            statusText = "尚未注册，点「直接注册」自动创建匿名账号"
            return
        }
        registered = true
        val sb = StringBuilder()
        try {
            val s = JSONObject(Mqlinkcore.summary(configFile.absolutePath))
            sb.append("账号：").append(s.optString("account_type", "free"))
            val license = s.optString("license")
            if (license.isNotEmpty()) sb.append("（").append(license).append("）")
            sb.append("\n隧道 IPv4：").append(s.optString("ipv4"))
            sb.append("\n隧道 IPv6：").append(s.optString("ipv6"))
            sb.append("\n选择：").append(if (transport == "h3") "HTTP/3" else "HTTP/2")
                .append(" · IPv").append(ipVersion).append(" 端点 ")
                .append(s.optString(if (ipVersion == 6) "endpoint_v6" else "endpoint_v4"))
                .append(":443")
        } catch (e: Exception) {
            sb.append("配置读取失败：").append(e.message)
        }
        try {
            val stats = JSONObject(Mqlinkcore.stats())
            if (stats.optBoolean("running")) {
                sb.append("\n流量：↑ ").append(humanBytes(stats.optLong("tx_bytes")))
                    .append("  ↓ ").append(humanBytes(stats.optLong("rx_bytes")))
                    .append("  重连 ").append(stats.optLong("reconnects")).append(" 次")
            }
        } catch (_: Exception) {
        }
        statusText = sb.toString()
    }

    LaunchedEffect(Unit) {
        while (true) {
            refresh()
            delay(1000)
        }
    }

    fun startVpn() {
        val intent = Intent(context, MQlinkVpnService::class.java)
            .setAction(MQlinkVpnService.ACTION_START)
        context.startForegroundService(intent)
    }

    val vpnLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            startVpn()
        } else {
            AppLog.add("VPN 权限被拒绝")
        }
        refresh()
    }

    fun connect() {
        if (!registered) {
            AppLog.add("先点「直接注册」")
            return
        }
        val prepare = VpnService.prepare(context)
        if (prepare == null) startVpn() else vpnLauncher.launch(prepare)
    }

    fun register() {
        busy = true
        scope.launch {
            try {
                val summary = withContext(Dispatchers.IO) {
                    Mqlinkcore.register(
                        configFile.absolutePath,
                        "PC",
                        "${Build.MANUFACTURER} ${Build.MODEL}"
                    )
                }
                AppLog.add("注册成功：$summary")
            } catch (e: Exception) {
                AppLog.add("注册失败：${e.message}")
            } finally {
                busy = false
                refresh()
            }
        }
    }

    fun applyLicense() {
        val license = licenseInput.trim()
        if (license.isEmpty()) {
            AppLog.add("先填 WARP+ 密钥")
            return
        }
        busy = true
        scope.launch {
            try {
                val summary = withContext(Dispatchers.IO) {
                    Mqlinkcore.applyLicense(configFile.absolutePath, license)
                }
                AppLog.add("绑定成功：$summary（重新连接后生效）")
                licenseInput = ""
            } catch (e: Exception) {
                AppLog.add("绑定失败：${e.message}")
            } finally {
                busy = false
                refresh()
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("MQlink", fontWeight = FontWeight.Bold)
                        Text(
                            "Cloudflare WARP · CONNECT-IP · v${Mqlinkcore.version()}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = MaterialTheme.colorScheme.surfaceVariant
                )
            ) {
                Column(Modifier.padding(16.dp)) {
                    Text(
                        when {
                            connected -> "● 已连接"
                            running -> "● 连接中…"
                            registered -> "○ 未连接"
                            else -> "○ 未注册"
                        },
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                        color = if (connected) Color(0xFF2EAB66)
                        else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(statusText, style = MaterialTheme.typography.bodyMedium)
                }
            }

            Text("传输协议", style = MaterialTheme.typography.titleSmall)
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                SegmentedButton(
                    selected = transport == "h2",
                    onClick = {
                        if (transport != "h2") {
                            transport = "h2"
                            prefs.edit().putString(MQlinkVpnService.KEY_TRANSPORT, "h2").apply()
                            AppLog.add(
                                "传输协议切换为 HTTP/2 (TCP)" +
                                    if (running) "，断开重连后生效" else ""
                            )
                            refresh()
                        }
                    },
                    shape = SegmentedButtonDefaults.itemShape(0, 2)
                ) { Text("HTTP/2 (TCP)") }
                SegmentedButton(
                    selected = transport == "h3",
                    onClick = {
                        if (transport != "h3") {
                            transport = "h3"
                            prefs.edit().putString(MQlinkVpnService.KEY_TRANSPORT, "h3").apply()
                            AppLog.add(
                                "传输协议切换为 HTTP/3 (QUIC/UDP)" +
                                    if (running) "，断开重连后生效" else ""
                            )
                            refresh()
                        }
                    },
                    shape = SegmentedButtonDefaults.itemShape(1, 2)
                ) { Text("HTTP/3 (QUIC)") }
            }

            Text("端点", style = MaterialTheme.typography.titleSmall)
            SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                SegmentedButton(
                    selected = ipVersion == 4,
                    onClick = {
                        if (ipVersion != 4) {
                            ipVersion = 4
                            prefs.edit().putInt(MQlinkVpnService.KEY_IP_VERSION, 4).apply()
                            AppLog.add("端点切换为 IPv4" + if (running) "，断开重连后生效" else "")
                            refresh()
                        }
                    },
                    shape = SegmentedButtonDefaults.itemShape(0, 2)
                ) { Text("IPv4 端点") }
                SegmentedButton(
                    selected = ipVersion == 6,
                    onClick = {
                        if (ipVersion != 6) {
                            ipVersion = 6
                            prefs.edit().putInt(MQlinkVpnService.KEY_IP_VERSION, 6).apply()
                            AppLog.add("端点切换为 IPv6" + if (running) "，断开重连后生效" else "")
                            refresh()
                        }
                    },
                    shape = SegmentedButtonDefaults.itemShape(1, 2)
                ) { Text("IPv6 端点") }
            }

            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = { if (registered) showReregister = true else register() },
                    enabled = !busy && !running,
                    modifier = Modifier.weight(1f)
                ) { Text(if (registered) "重新注册" else "直接注册") }
                Button(
                    onClick = { connect() },
                    enabled = registered && !running,
                    modifier = Modifier.weight(1f)
                ) { Text("连接") }
                OutlinedButton(
                    onClick = {
                        context.startService(
                            Intent(context, MQlinkVpnService::class.java)
                                .setAction(MQlinkVpnService.ACTION_STOP)
                        )
                        refresh()
                    },
                    enabled = running,
                    modifier = Modifier.weight(1f)
                ) { Text("断开") }
            }

            Row(
                Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = licenseInput,
                    onValueChange = { licenseInput = it },
                    label = { Text("WARP+ 密钥（可选）") },
                    singleLine = true,
                    modifier = Modifier.weight(1f)
                )
                Button(
                    onClick = { applyLicense() },
                    enabled = !busy && registered
                ) { Text("绑定密钥") }
            }

            Text(
                "点「直接注册」自动创建匿名账号并登记 MASQUE 设备密钥，配置只存在应用私有目录。" +
                    "HTTP/3 走 QUIC/UDP 443，HTTP/2 走 TCP 443，UDP 被封的网络选 HTTP/2。" +
                    "断线自动重连。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            Card(Modifier.fillMaxWidth()) {
                SelectionContainer {
                    Text(
                        logText.ifEmpty { "日志" },
                        modifier = Modifier.padding(12.dp),
                        fontFamily = FontFamily.Monospace,
                        fontSize = 11.sp,
                        lineHeight = 15.sp
                    )
                }
            }
            Spacer(Modifier.height(16.dp))
        }
    }

    if (showReregister) {
        AlertDialog(
            onDismissRequest = { showReregister = false },
            title = { Text("重新注册") },
            text = { Text("会生成一个全新的匿名账号覆盖当前账号，确定吗？") },
            confirmButton = {
                TextButton(onClick = {
                    showReregister = false
                    register()
                }) { Text("重新注册") }
            },
            dismissButton = {
                TextButton(onClick = { showReregister = false }) { Text("取消") }
            }
        )
    }
}

private fun humanBytes(bytes: Long): String = when {
    bytes < 1024 -> "$bytes B"
    bytes < 1024 * 1024 -> "%.1f KB".format(bytes / 1024.0)
    bytes < 1024L * 1024 * 1024 -> "%.1f MB".format(bytes / (1024.0 * 1024))
    else -> "%.2f GB".format(bytes / (1024.0 * 1024 * 1024))
}
