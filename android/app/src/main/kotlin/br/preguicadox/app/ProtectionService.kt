package br.preguicadox.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.ComponentName
import android.content.Intent
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.service.quicksettings.TileService
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructPollfd
import android.util.Log
import br.preguicadox.dns.DnsFilter
import br.preguicadox.dns.DomainPolicy
import br.preguicadox.dns.TunnelDnsPacket
import java.net.InetAddress
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong

internal object ProtectionState {
    val blocked = AtomicLong()
}

class ProtectionService : VpnService() {
    private val main = Handler(Looper.getMainLooper())
    private var session: Session? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action != START) {
            stopProtection()
            return START_NOT_STICKY
        }
        if (session == null) startProtection()
        return START_NOT_STICKY
    }

    private fun startProtection() {
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
            .remove(PROTECTION_ERROR_KEY)
            .putLong(PROTECTION_BLOCKED_KEY, 0)
            .apply()
        ProtectionState.blocked.set(0)
        report("starting", null)
        try {
            startForeground(NOTIFICATION_ID, notification())
            check(prepare(this) == null)
            session = Session().also { it.start() }
        } catch (e: Exception) {
            fail(e)
        }
    }

    private fun fail(error: Exception) {
        Log.w("PreguicaDoX", "Falha ao manter a VPN DNS", error)
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
            .putString(PROTECTION_ERROR_KEY, "A VPN foi encerrada. Verifique a autorização e tente ativá-la novamente.")
            .apply()
        stopProtection()
    }

    override fun onRevoke() {
        main.post { stopProtection() }
    }

    override fun onDestroy() {
        clearProtection()
        super.onDestroy()
    }

    private fun stopProtection() {
        clearProtection()
        stopSelf()
    }

    private fun clearProtection() {
        session?.close()
        session = null
        stopForeground(STOP_FOREGROUND_REMOVE)
        saveBlockedCount()
        if (protectionStatus() != "off") report("off")
    }

    private fun report(status: String, error: String? = getSharedPreferences(PREFS, MODE_PRIVATE)
        .getString(PROTECTION_ERROR_KEY, null)) {
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
            .putString(PROTECTION_STATUS_KEY, status)
            .putLong(PROTECTION_BLOCKED_KEY, ProtectionState.blocked.get())
            .also { edit -> if (error == null) edit.remove(PROTECTION_ERROR_KEY) else edit.putString(PROTECTION_ERROR_KEY, error) }
            .apply()
        broadcastState(status, error)
        TileService.requestListeningState(this, ComponentName(this, ProtectionTile::class.java))
    }

    private fun saveBlockedCount() {
        getSharedPreferences(PREFS, MODE_PRIVATE).edit()
            .putLong(PROTECTION_BLOCKED_KEY, ProtectionState.blocked.get()).apply()
        broadcastState(protectionStatus(), getSharedPreferences(PREFS, MODE_PRIVATE)
            .getString(PROTECTION_ERROR_KEY, null))
    }

    private fun broadcastState(status: String, error: String?) {
        sendBroadcast(Intent(this, ProtectionStateReceiver::class.java)
            .setAction(PROTECTION_STATE_ACTION)
            .putExtra(PROTECTION_STATUS_KEY, status)
            .putExtra(PROTECTION_BLOCKED_KEY, ProtectionState.blocked.get())
            .putExtra(PROTECTION_ERROR_KEY, error))
    }

    private fun notification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(NotificationChannel(
            CHANNEL, "Proteção DNS em segundo plano", NotificationManager.IMPORTANCE_LOW,
        ))
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        val stop = PendingIntent.getService(this, 1, Intent(this, javaClass).setAction(STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
        return Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_protection)
            .setContentTitle("Preguiça do X")
            .setContentText("Filtro DNS em segundo plano")
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .addAction(Notification.Action.Builder(null, "Desativar", stop).build())
            .build()
    }

    private inner class Session : AutoCloseable {
        private val resolver = EncryptedResolver()
        private val workers = ThreadPoolExecutor(
            2, 4, 20, TimeUnit.SECONDS, ArrayBlockingQueue(24), ThreadPoolExecutor.DiscardPolicy(),
        ).apply { allowCoreThreadTimeOut(true) }
        private val lock = Any()
        private var tunnel: ParcelFileDescriptor? = null
        @Volatile private var closed = false

        fun start() {
            Thread(::run, "preguica-dns-tun").start()
        }

        private fun run() {
            try {
                val prefs = getSharedPreferences(PREFS, MODE_PRIVATE)
                val rules = Rules(this@ProtectionService, prefs.getString(RULES_KEY, "").orEmpty())
                val filter = DnsFilter(DomainPolicy {
                    rules.isBlocked(it).also { hit ->
                        if (hit && !closed) {
                            val count = ProtectionState.blocked.incrementAndGet()
                            if (count % 16L == 0L) saveBlockedCount()
                        }
                    }
                }, resolver)
                val dns4 = InetAddress.getByName(DNS4).address
                val dns6 = InetAddress.getByName(DNS6).address
                val config = Builder()
                    .setSession("Preguiça do X")
                    .setMtu(MTU)
                    .addAddress("192.0.2.1", 32)
                    .addAddress("fd42:7078::1", 128)
                    .addDnsServer(DNS4)
                    .addDnsServer(DNS6)
                    .addRoute(DNS4, 32)
                    .addRoute(DNS6, 128)
                    .addDisallowedApplication(packageName)
                val fd = synchronized(lock) {
                    if (closed) return
                    val current = checkNotNull(config.establish()) { "VPN não autorizada" }
                    tunnel = current
                    current.fileDescriptor
                }
                main.post { if (session === this && !closed) report("on") }
                val poll = StructPollfd().apply {
                    this.fd = fd
                    events = OsConstants.POLLIN.toShort()
                }
                val fds = arrayOf(poll)
                val buffer = ByteArray(MTU + 1)
                while (!closed) {
                    if (Os.poll(fds, 1000) == 0 || closed) continue
                    check(poll.revents.toInt() and OsConstants.POLLIN != 0) { "Túnel desconectado" }
                    val count = try {
                        Os.read(fd, buffer, 0, buffer.size)
                    } catch (e: ErrnoException) {
                        if (e.errno == OsConstants.EAGAIN || e.errno == OsConstants.EINTR) continue
                        throw e
                    }
                    if (count <= 0) continue
                    val packet = TunnelDnsPacket.parse(buffer, count, dns4, dns6) ?: continue
                    workers.execute {
                        if (closed) return@execute
                        val message = filter.resolve(packet.query) ?: return@execute
                        val reply = packet.reply(message, MTU) ?: return@execute
                        synchronized(lock) {
                            if (!closed) {
                                try {
                                    Os.write(fd, reply, 0, reply.size)
                                } catch (e: ErrnoException) {
                                    if (e.errno != OsConstants.EAGAIN && e.errno != OsConstants.EINTR) {
                                        main.post { if (session === this && !closed) fail(e) }
                                    }
                                }
                            }
                        }
                    }
                }
            } catch (e: Exception) {
                main.post { if (session === this && !closed) fail(e) }
            }
        }

        override fun close() {
            synchronized(lock) {
                closed = true
                runCatching { tunnel?.close() }
                tunnel = null
            }
            workers.shutdownNow()
            resolver.close()
        }
    }

    companion object {
        const val START = "br.preguicadox.app.START"
        const val STOP = "br.preguicadox.app.STOP"
        private const val CHANNEL = "dns_protection"
        private const val NOTIFICATION_ID = 17
        private const val MTU = 4096
        private const val DNS4 = "192.0.2.2"
        private const val DNS6 = "fd42:7078::2"
    }
}
