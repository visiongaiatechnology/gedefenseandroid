package de.visiongaia.gedefense.mobile

import de.visiongaia.gedefense.mobile.core.IpAddress
import de.visiongaia.gedefense.mobile.core.PrivacyAction
import java.util.LinkedHashMap

class FullFlowAnalytics {
    private val lock = Any()
    private val flows = LinkedHashMap<Long, FlowMeta>()
    private val apps = LinkedHashMap<String, MutableApp>()
    private val countries = HashMap<String, MutableCountry>()
    private val domains = HashMap<String, Long>()
    private val destinations = LinkedHashSet<String>()
    private val historyBuckets = LinkedHashMap<Long, HourlyHistoryBucket>()

    private val unresolvedClosed = LinkedHashMap<Pair<String, IpAddress>, UnresolvedSample>()
    private var startedAt = 0L
    private var updatedAt = 0L
    private var txBytes = 0L
    private var rxBytes = 0L
    private var blocked = 0L
    private var correlated = 0L
    private var annotated = 0L
    private var transportErrors = 0L
    private var openedFlows = 0L
    private var privacyObserved = 0L
    private var privacyBlocked = 0L
    private var encryptedDnsObserved = 0L
    private var encryptedDnsBlocked = 0L
    private var state = "IDLE"

    private fun currentBucketLocked(now: Long = System.currentTimeMillis()): HourlyHistoryBucket {
        val hourKey = (now / HOUR_MS) * HOUR_MS
        historyBuckets[hourKey]?.let { return it }
        while (historyBuckets.size >= MAX_HISTORY_HOURS) {
            val oldest = historyBuckets.keys.minOrNull() ?: break
            historyBuckets.remove(oldest)
        }
        return HourlyHistoryBucket(hourKey).also { historyBuckets[hourKey] = it }
    }

    fun snapshotForWindow(windowHours: Int, now: Long = System.currentTimeMillis()): FullFlowAnalyticsSnapshot = synchronized(lock) {
        if (windowHours <= 0) return@synchronized snapshotLocked()
        val cutoff = now - windowHours.toLong() * HOUR_MS
        val mergedApps = LinkedHashMap<String, MutableApp>()
        val mergedCountries = HashMap<String, MutableCountry>()
        val mergedDomains = HashMap<String, Long>()
        var wTx = 0L
        var wRx = 0L
        var wBlocked = 0L
        var earliest = 0L

        for (bucket in historyBuckets.values) {
            if (bucket.hourStartMillis + HOUR_MS < cutoff) continue
            if (earliest == 0L || bucket.hourStartMillis < earliest) earliest = bucket.hourStartMillis
            wTx = saturatingAdd(wTx, bucket.txBytes)
            wRx = saturatingAdd(wRx, bucket.rxBytes)
            wBlocked = saturatingAdd(wBlocked, bucket.blockedFlows)
            for ((cc, c) in bucket.countries) {
                val target = mergedCountries.getOrPut(cc) { MutableCountry() }
                target.bytes = saturatingAdd(target.bytes, c.bytes)
                target.flows += c.flows
            }
            for ((dom, q) in bucket.domains) {
                mergedDomains[dom] = saturatingAdd(mergedDomains[dom] ?: 0L, q)
            }
            for ((owner, srcApp) in bucket.apps) {
                val dstApp = mergedApps.getOrPut(owner) { MutableApp(owner, srcApp.label) }
                dstApp.tx = saturatingAdd(dstApp.tx, srcApp.tx)
                dstApp.rx = saturatingAdd(dstApp.rx, srcApp.rx)
                dstApp.opened = saturatingAdd(dstApp.opened, srcApp.opened)
                dstApp.blocked = saturatingAdd(dstApp.blocked, srcApp.blocked)
                for ((cc, c) in srcApp.countries) {
                    val target = dstApp.countries.getOrPut(cc) { MutableCountry() }
                    target.bytes = saturatingAdd(target.bytes, c.bytes)
                    target.flows += c.flows
                }
                for ((dom, q) in srcApp.domains) {
                    dstApp.domains[dom] = saturatingAdd(dstApp.domains[dom] ?: 0L, q)
                }
            }
        }
        val appList = mergedApps.values.asSequence()
            .map { app ->
                AppFlowTraffic(
                    app.owner, app.label, app.tx, app.rx, apps[app.owner]?.active ?: 0, app.opened, app.blocked, 0L, 0L,
                    topCountries(app.countries), topDomains(app.domains), app.clientHellos.toList(),
                    app.flowOpenTimes.toList(),
                )
            }
            .sortedByDescending { it.totalBytes }
            .take(MAX_APPS)
            .toList()
        FullFlowAnalyticsSnapshot(
            state = state,
            startedAtMillis = if (earliest > 0L) earliest else startedAt,
            updatedAtMillis = updatedAt,
            txBytes = wTx,
            rxBytes = wRx,
            activeFlows = flows.size,
            blockedFlows = wBlocked,
            correlatedFlows = correlated,
            annotatedFlows = annotated,
            topCountries = topCountries(mergedCountries),
            topDomains = topDomains(mergedDomains),
            apps = appList,
            transportErrors = transportErrors,
            uniqueDestinations = destinations.size,
            uniqueCountries = mergedCountries.size,
            openedFlows = openedFlows,
            privacyObserved = privacyObserved,
            privacyBlocked = privacyBlocked,
            encryptedDnsObserved = encryptedDnsObserved,
            encryptedDnsBlocked = encryptedDnsBlocked,
        )
    }

    fun reset(now: Long = System.currentTimeMillis()) = synchronized(lock) {
        flows.clear(); apps.clear(); countries.clear(); domains.clear(); destinations.clear(); unresolvedClosed.clear()
        startedAt = now; updatedAt = now; txBytes = 0L; rxBytes = 0L
        blocked = 0L; correlated = 0L; annotated = 0L; transportErrors = 0L
        openedFlows = 0L; privacyObserved = 0L; privacyBlocked = 0L
        encryptedDnsObserved = 0L; encryptedDnsBlocked = 0L
        state = "ACTIVE"
    }

    fun stop() = synchronized(lock) {
        flows.clear(); apps.values.forEach { it.active = 0 }
        updatedAt = System.currentTimeMillis(); state = "STOPPED"
    }

    fun open(id: Long, owner: String, label: String, country: String, action: Int, destination: String? = null, destinationIp: IpAddress? = null) = synchronized(lock) {
        if (flows.size >= MAX_FLOWS) return@synchronized
        if (!destination.isNullOrBlank()) {
            if (destination !in destinations) {
                if (destinations.size >= MAX_DESTINATIONS) {
                    val it = destinations.iterator()
                    if (it.hasNext()) { it.next(); it.remove() }
                }
                destinations += destination.take(256)
            }
        }
        val app = apps.getOrPut(owner) { MutableApp(owner, label) }
        app.active = (app.active + 1).coerceAtMost(MAX_FLOWS)
        app.opened = saturatingAdd(app.opened, 1L)
        if (action == ACTION_CORRELATE) { app.correlated++; correlated++ }
        if (action == ACTION_ANNOTATE) { app.annotated++; annotated++ }
        flows[id] = FlowMeta(owner, label, country, action, destinationIp)
        openedFlows = saturatingAdd(openedFlows, 1L)
        while (app.flowOpenTimes.size >= MAX_FLOW_OPEN_TIMES_PER_APP) {
            app.flowOpenTimes.removeFirst()
        }
        app.flowOpenTimes.addLast(System.currentTimeMillis())
        countries.getOrPut(country) { MutableCountry() }.flows++
        app.countries.getOrPut(country) { MutableCountry() }.flows++
        val bucket = currentBucketLocked()
        bucket.countries.getOrPut(country) { MutableCountry() }.flows++
        val hApp = bucket.apps.getOrPut(owner) { MutableApp(owner, label) }
        hApp.opened = saturatingAdd(hApp.opened, 1L)
        hApp.countries.getOrPut(country) { MutableCountry() }.flows++
        updatedAt = System.currentTimeMillis()
    }

    fun update(id: Long, txTotal: Long, rxTotal: Long) = synchronized(lock) {
        val flow = flows[id] ?: return@synchronized
        val tx = txTotal.coerceAtLeast(0L); val rx = rxTotal.coerceAtLeast(0L)
        val dtx = (tx - flow.tx).coerceAtLeast(0L); val drx = (rx - flow.rx).coerceAtLeast(0L)
        flow.tx = maxOf(flow.tx, tx); flow.rx = maxOf(flow.rx, rx)
        addBytes(flow.owner, flow.country, dtx, drx)
        updatedAt = System.currentTimeMillis()
    }

    fun close(id: Long, txTotal: Long, rxTotal: Long) = synchronized(lock) {
        val flow = flows[id] ?: return@synchronized
        val dtx = (txTotal.coerceAtLeast(0L) - flow.tx).coerceAtLeast(0L)
        val drx = (rxTotal.coerceAtLeast(0L) - flow.rx).coerceAtLeast(0L)
        addBytes(flow.owner, flow.country, dtx, drx)
        if (flow.country == "ZZ" && flow.destinationIp != null) {
            val key = flow.owner to flow.destinationIp
            if (unresolvedClosed.size >= MAX_DESTINATIONS && key !in unresolvedClosed) {
                val it = unresolvedClosed.iterator()
                if (it.hasNext()) { it.next(); it.remove() }
            }
            val sample = unresolvedClosed.getOrPut(key) { UnresolvedSample(flow.owner, flow.destinationIp) }
            sample.bytes = saturatingAdd(sample.bytes, saturatingAdd(flow.tx, flow.rx))
            sample.flows++
        }
        apps[flow.owner]?.let { it.active = (it.active - 1).coerceAtLeast(0) }
        flows.remove(id); updatedAt = System.currentTimeMillis()
    }

    fun blocked(owner: String, label: String, country: String, bytes: Long, destination: String? = null) = synchronized(lock) {
        if (!destination.isNullOrBlank()) {
            if (destination !in destinations) {
                if (destinations.size >= MAX_DESTINATIONS) {
                    val it = destinations.iterator()
                    if (it.hasNext()) { it.next(); it.remove() }
                }
                destinations += destination.take(256)
            }
        }
        val app = apps.getOrPut(owner) { MutableApp(owner, label) }
        app.blocked++; blocked++
        val safe = bytes.coerceIn(0L, MAX_EVENT_BYTES)
        app.tx = saturatingAdd(app.tx, safe); txBytes = saturatingAdd(txBytes, safe)
        app.countries.getOrPut(country) { MutableCountry() }.apply { this.bytes = saturatingAdd(this.bytes, safe); flows++ }
        countries.getOrPut(country) { MutableCountry() }.apply { this.bytes = saturatingAdd(this.bytes, safe); flows++ }
        val bucket = currentBucketLocked()
        bucket.blockedFlows = saturatingAdd(bucket.blockedFlows, 1L)
        bucket.txBytes = saturatingAdd(bucket.txBytes, safe)
        bucket.countries.getOrPut(country) { MutableCountry() }.apply { this.bytes = saturatingAdd(this.bytes, safe); flows++ }
        val hApp = bucket.apps.getOrPut(owner) { MutableApp(owner, label) }
        hApp.blocked = saturatingAdd(hApp.blocked, 1L)
        hApp.tx = saturatingAdd(hApp.tx, safe)
        hApp.countries.getOrPut(country) { MutableCountry() }.apply { this.bytes = saturatingAdd(this.bytes, safe); flows++ }
        updatedAt = System.currentTimeMillis()
    }

    fun dnsQuery(id: Long, domain: String) = synchronized(lock) {
        val flow = flows[id] ?: return@synchronized
        val safe = normalizeDomain(domain) ?: return@synchronized
        val app = apps[flow.owner] ?: return@synchronized
        app.domains[safe] = saturatingAdd(app.domains[safe] ?: 0L, 1L)
        domains[safe] = saturatingAdd(domains[safe] ?: 0L, 1L)
        trimCounterMap(app.domains, MAX_DOMAINS_PER_APP)
        trimCounterMap(domains, MAX_GLOBAL_DOMAINS)
        val bucket = currentBucketLocked()
        bucket.domains[safe] = saturatingAdd(bucket.domains[safe] ?: 0L, 1L)
        trimCounterMap(bucket.domains, MAX_GLOBAL_DOMAINS)
        val hApp = bucket.apps.getOrPut(flow.owner) { MutableApp(flow.owner, flow.label) }
        hApp.domains[safe] = saturatingAdd(hApp.domains[safe] ?: 0L, 1L)
        trimCounterMap(hApp.domains, MAX_DOMAINS_PER_APP)
        updatedAt = System.currentTimeMillis()
    }

    fun clientHello(
        id: Long,
        transport: String,
        sni: String?,
        alpn: String?,
        ja4: String,
        ja3: String,
        ech: Boolean,
    ): String? = synchronized(lock) {
        if (transport != "tls" && transport != "quic") return@synchronized null
        val flow = flows[id] ?: return@synchronized null
        val app = apps[flow.owner] ?: return@synchronized null
        if (!sni.isNullOrBlank()) {
            val safe = normalizeDomain(sni)
            if (safe != null) {
                if (safe !in app.domains) {
                    app.domains[safe] = saturatingAdd(app.domains[safe] ?: 0L, 1L)
                    trimCounterMap(app.domains, MAX_DOMAINS_PER_APP)
                }
                if (safe !in domains) {
                    domains[safe] = saturatingAdd(domains[safe] ?: 0L, 1L)
                    trimCounterMap(domains, MAX_GLOBAL_DOMAINS)
                }
            }
        }
        val safeJa4 = ja4.trim().take(MAX_CLIENT_HELLO_FINGERPRINT_CHARS)
        if (safeJa4.isNotEmpty()) {
            val observation = ClientHelloTelemetry(
                transport = transport,
                alpn = alpn?.trim()?.takeIf { it.isNotEmpty() }?.take(32),
                ja4 = safeJa4,
                ja3 = ja3.trim().take(MAX_CLIENT_HELLO_FINGERPRINT_CHARS),
                ech = ech,
                observedAtMillis = System.currentTimeMillis(),
            )
            app.clientHellos.removeAll { existing ->
                existing.transport == observation.transport &&
                    existing.alpn == observation.alpn &&
                    existing.ja4 == observation.ja4 &&
                    existing.ja3 == observation.ja3 &&
                    existing.ech == observation.ech
            }
            while (app.clientHellos.size >= MAX_CLIENT_HELLOS_PER_APP) {
                app.clientHellos.removeFirst()
            }
            app.clientHellos.addLast(observation)
        }
        updatedAt = System.currentTimeMillis()
        flow.owner
    }

    fun transportError() = synchronized(lock) { transportErrors++; updatedAt = System.currentTimeMillis() }

    fun activeFlowCount(): Int = synchronized(lock) { flows.size }
    fun flowOwner(id: Long): String? = synchronized(lock) { flows[id]?.owner }
    fun openedFlowCount(): Long = synchronized(lock) { openedFlows }

    /** Counts OBSERVE and BLOCK separately; an observe must never inflate blocked telemetry. */
    fun privacyDecision(action: PrivacyAction, encryptedDns: Boolean) = synchronized(lock) {
        when (action) {
            PrivacyAction.OBSERVE -> {
                privacyObserved = saturatingAdd(privacyObserved, 1L)
                if (encryptedDns) encryptedDnsObserved = saturatingAdd(encryptedDnsObserved, 1L)
            }
            PrivacyAction.BLOCK -> {
                privacyBlocked = saturatingAdd(privacyBlocked, 1L)
                if (encryptedDns) encryptedDnsBlocked = saturatingAdd(encryptedDnsBlocked, 1L)
            }
            PrivacyAction.ALLOW -> Unit
        }
        updatedAt = System.currentTimeMillis()
    }

    fun reclassifyUnknownCountries(lookup: (IpAddress) -> String?) = synchronized(lock) {
        for (flow in flows.values) {
            if (flow.country != "ZZ") continue
            val resolved = lookup(flow.destinationIp ?: continue) ?: continue
            if (resolved == "ZZ") continue
            val flowBytes = saturatingAdd(flow.tx, flow.rx)
            flow.country = resolved
            moveCountryStats(countries, "ZZ", resolved, flowBytes, 1)
            apps[flow.owner]?.let { app -> moveCountryStats(app.countries, "ZZ", resolved, flowBytes, 1) }
            historyBuckets.values.forEach { bucket ->
                if ("ZZ" in bucket.countries) moveCountryStats(bucket.countries, "ZZ", resolved, flowBytes, 1)
                bucket.apps[flow.owner]?.let { hApp ->
                    if ("ZZ" in hApp.countries) moveCountryStats(hApp.countries, "ZZ", resolved, flowBytes, 1)
                }
            }
        }
        val iterator = unresolvedClosed.iterator()
        while (iterator.hasNext()) {
            val sample = iterator.next().value
            val resolved = lookup(sample.ip) ?: continue
            if (resolved == "ZZ") continue
            moveCountryStats(countries, "ZZ", resolved, sample.bytes, sample.flows)
            apps[sample.owner]?.let { app -> moveCountryStats(app.countries, "ZZ", resolved, sample.bytes, sample.flows) }
            historyBuckets.values.forEach { bucket ->
                if ("ZZ" in bucket.countries) moveCountryStats(bucket.countries, "ZZ", resolved, sample.bytes, sample.flows)
                bucket.apps[sample.owner]?.let { hApp ->
                    if ("ZZ" in hApp.countries) moveCountryStats(hApp.countries, "ZZ", resolved, sample.bytes, sample.flows)
                }
            }
            iterator.remove()
        }
        updatedAt = System.currentTimeMillis()
    }

    fun snapshot(): FullFlowAnalyticsSnapshot = synchronized(lock) {
        snapshotLocked()
    }

    private fun snapshotLocked(): FullFlowAnalyticsSnapshot {
        val appList = apps.values.asSequence()
            .map { app ->
                AppFlowTraffic(
                    app.owner, app.label, app.tx, app.rx, app.active, app.opened, app.blocked, app.correlated, app.annotated,
                    topCountries(app.countries), topDomains(app.domains), app.clientHellos.toList(),
                    app.flowOpenTimes.toList(),
                )
            }
            .sortedByDescending { it.totalBytes }
            .take(MAX_APPS)
            .toList()
        return FullFlowAnalyticsSnapshot(
            state, startedAt, updatedAt, txBytes, rxBytes, flows.size, blocked, correlated, annotated,
            topCountries(countries), topDomains(domains), appList, transportErrors,
            destinations.size, countries.size, openedFlows,
            privacyObserved, privacyBlocked, encryptedDnsObserved, encryptedDnsBlocked,
        )
    }

    private fun addBytes(owner: String, country: String, dtx: Long, drx: Long) {
        val app = apps[owner] ?: return
        app.tx = saturatingAdd(app.tx, dtx); app.rx = saturatingAdd(app.rx, drx)
        txBytes = saturatingAdd(txBytes, dtx); rxBytes = saturatingAdd(rxBytes, drx)
        val total = saturatingAdd(dtx, drx)
        app.countries.getOrPut(country) { MutableCountry() }.bytes = saturatingAdd(app.countries[country]?.bytes ?: 0L, total)
        countries.getOrPut(country) { MutableCountry() }.bytes = saturatingAdd(countries[country]?.bytes ?: 0L, total)
        if (total > 0L) {
            val bucket = currentBucketLocked()
            bucket.txBytes = saturatingAdd(bucket.txBytes, dtx)
            bucket.rxBytes = saturatingAdd(bucket.rxBytes, drx)
            bucket.countries.getOrPut(country) { MutableCountry() }.bytes = saturatingAdd(bucket.countries[country]?.bytes ?: 0L, total)
            val hApp = bucket.apps.getOrPut(owner) { MutableApp(owner, app.label) }
            hApp.tx = saturatingAdd(hApp.tx, dtx)
            hApp.rx = saturatingAdd(hApp.rx, drx)
            hApp.countries.getOrPut(country) { MutableCountry() }.bytes = saturatingAdd(hApp.countries[country]?.bytes ?: 0L, total)
        }
    }

    companion object {
        const val ACTION_ANNOTATE = 1
        const val ACTION_CORRELATE = 2
        const val ACTION_BLOCK = 3
        private const val MAX_FLOWS = 8192
        private const val MAX_DESTINATIONS = 4096
        private const val MAX_APPS = 96
        private const val MAX_EVENT_BYTES = 65_535L
        private const val MAX_DOMAINS_PER_APP = 256
        private const val MAX_GLOBAL_DOMAINS = 1024
        private const val MAX_CLIENT_HELLOS_PER_APP = 128
        private const val MAX_CLIENT_HELLO_FINGERPRINT_CHARS = 64
        private const val MAX_FLOW_OPEN_TIMES_PER_APP = 128
        private const val MAX_HISTORY_HOURS = 168
        private const val HOUR_MS = 60L * 60L * 1000L
    }
}
