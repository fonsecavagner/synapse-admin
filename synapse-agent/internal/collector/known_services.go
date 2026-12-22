// Copyright (C) 2026 Vagner Fonseca / Synapse Admin Project.
// SPDX-License-Identifier: AGPL-3.0-only; see LICENSE for the full text.

package collector

import (
	"sort"
	"strings"
)

// KnownServiceSpec describes a well-known Linux, Windows or macOS infrastructure service.
type KnownServiceSpec struct {
	Label    string
	Category string
}

// knownServicesCatalog maps lowercase canonical service names (without .service) to category and display label.
var knownServicesCatalog = map[string]KnownServiceSpec{
	// --- Linux: Acesso remoto & Rede ---
	"ssh":              {Label: "OpenSSH Server", Category: "Acesso Remoto"},
	"sshd":             {Label: "OpenSSH Server", Category: "Acesso Remoto"},
	"xrdp":             {Label: "XRDP Remote Desktop", Category: "Acesso Remoto"},
	"cockpit":          {Label: "Cockpit Web Console", Category: "Acesso Remoto"},
	"openvpn":          {Label: "OpenVPN", Category: "Rede/VPN"},
	"openvpn-server":   {Label: "OpenVPN Server", Category: "Rede/VPN"},
	"wg-quick":         {Label: "WireGuard VPN", Category: "Rede/VPN"},
	"tailscaled":       {Label: "Tailscale VPN", Category: "Rede/VPN"},
	"zerotier-one":     {Label: "ZeroTier VPN", Category: "Rede/VPN"},
	"named":            {Label: "BIND9 DNS", Category: "Rede/DNS/DHCP"},
	"bind9":            {Label: "BIND9 DNS", Category: "Rede/DNS/DHCP"},
	"unbound":          {Label: "Unbound DNS", Category: "Rede/DNS/DHCP"},
	"dnsmasq":          {Label: "Dnsmasq DNS/DHCP", Category: "Rede/DNS/DHCP"},
	"isc-dhcp-server":  {Label: "ISC DHCP Server", Category: "Rede/DNS/DHCP"},
	"kea-dhcp4-server": {Label: "Kea DHCPv4 Server", Category: "Rede/DNS/DHCP"},
	"systemd-resolved": {Label: "systemd-resolved DNS", Category: "Rede/DNS/DHCP"},
	"networkmanager":   {Label: "NetworkManager", Category: "Rede/DNS/DHCP"},
	"snmpd":            {Label: "Net-SNMP Daemon", Category: "Monitoramento"},
	"zabbix-agent":     {Label: "Zabbix Agent", Category: "Monitoramento"},
	"zabbix-agent2":    {Label: "Zabbix Agent 2", Category: "Monitoramento"},
	"node_exporter":    {Label: "Prometheus Node Exporter", Category: "Monitoramento"},

	// --- Linux: Web & Proxy ---
	"nginx":      {Label: "Nginx Web/Proxy", Category: "Web"},
	"apache2":    {Label: "Apache HTTP Server", Category: "Web"},
	"httpd":      {Label: "Apache HTTP Server", Category: "Web"},
	"caddy":      {Label: "Caddy Web Server", Category: "Web"},
	"haproxy":    {Label: "HAProxy Load Balancer", Category: "Web"},
	"traefik":    {Label: "Traefik Reverse Proxy", Category: "Web"},
	"tomcat":     {Label: "Apache Tomcat", Category: "Web"},
	"tomcat9":    {Label: "Apache Tomcat 9", Category: "Web"},
	"tomcat10":   {Label: "Apache Tomcat 10", Category: "Web"},
	"php-fpm":    {Label: "PHP-FPM", Category: "Web"},
	"php8.1-fpm": {Label: "PHP 8.1 FPM", Category: "Web"},
	"php8.2-fpm": {Label: "PHP 8.2 FPM", Category: "Web"},
	"php8.3-fpm": {Label: "PHP 8.3 FPM", Category: "Web"},

	// --- Linux: Banco de Dados & Cache ---
	"postgresql":      {Label: "PostgreSQL", Category: "Banco de Dados"},
	"mysql":           {Label: "MySQL Server", Category: "Banco de Dados"},
	"mysqld":          {Label: "MySQL Server", Category: "Banco de Dados"},
	"mariadb":         {Label: "MariaDB Server", Category: "Banco de Dados"},
	"mongod":          {Label: "MongoDB", Category: "Banco de Dados"},
	"redis":           {Label: "Redis Cache", Category: "Banco de Dados"},
	"redis-server":    {Label: "Redis Server", Category: "Banco de Dados"},
	"valkey":          {Label: "Valkey Cache", Category: "Banco de Dados"},
	"memcached":       {Label: "Memcached", Category: "Banco de Dados"},
	"mssql-server":    {Label: "SQL Server (Linux)", Category: "Banco de Dados"},
	"firebird":        {Label: "Firebird SQL", Category: "Banco de Dados"},
	"elasticsearch":   {Label: "Elasticsearch", Category: "Banco de Dados"},
	"opensearch":      {Label: "OpenSearch", Category: "Banco de Dados"},
	"rabbitmq-server": {Label: "RabbitMQ", Category: "Mensageria"},
	"kafka":           {Label: "Apache Kafka", Category: "Mensageria"},

	// --- Linux: Virtualização & Containers ---
	"docker":           {Label: "Docker Engine", Category: "Virtualização/Containers"},
	"containerd":       {Label: "containerd Runtime", Category: "Virtualização/Containers"},
	"podman":           {Label: "Podman", Category: "Virtualização/Containers"},
	"kubelet":          {Label: "Kubernetes Kubelet", Category: "Virtualização/Containers"},
	"k3s":              {Label: "K3s Kubernetes", Category: "Virtualização/Containers"},
	"libvirtd":         {Label: "Libvirt/KVM", Category: "Virtualização/Containers"},
	"qemu-guest-agent": {Label: "QEMU Guest Agent", Category: "Virtualização/Containers"},
	"pvedaemon":        {Label: "Proxmox VE Daemon", Category: "Virtualização/Containers"},
	"pveproxy":         {Label: "Proxmox VE Proxy", Category: "Virtualização/Containers"},
	"pve-cluster":      {Label: "Proxmox VE Cluster", Category: "Virtualização/Containers"},
	"corosync":         {Label: "Corosync Cluster", Category: "Virtualização/Containers"},

	// --- Linux: Arquivos, E-mail, Backup, Segurança & Sistema ---
	"smbd":                  {Label: "Samba SMB/CIFS", Category: "Arquivos"},
	"nmbd":                  {Label: "Samba NetBIOS", Category: "Arquivos"},
	"samba-ad-dc":           {Label: "Samba Active Directory DC", Category: "Diretório/AD"},
	"nfs-server":            {Label: "NFS Server", Category: "Arquivos"},
	"vsftpd":                {Label: "vsftpd FTP", Category: "Arquivos"},
	"postfix":               {Label: "Postfix SMTP", Category: "E-mail"},
	"dovecot":               {Label: "Dovecot IMAP/POP3", Category: "E-mail"},
	"exim4":                 {Label: "Exim4 MTA", Category: "E-mail"},
	"cups":                  {Label: "CUPS Impressão", Category: "Impressão"},
	"ufw":                   {Label: "UFW Firewall", Category: "Segurança"},
	"firewalld":             {Label: "Firewalld", Category: "Segurança"},
	"nftables":              {Label: "nftables Firewall", Category: "Segurança"},
	"fail2ban":              {Label: "Fail2ban IPS", Category: "Segurança"},
	"clamav-daemon":         {Label: "ClamAV Antivírus", Category: "Segurança"},
	"auditd":                {Label: "Linux Audit Daemon", Category: "Segurança"},
	"chrony":                {Label: "Chrony NTP", Category: "Sistema"},
	"chronyd":               {Label: "Chrony NTP", Category: "Sistema"},
	"systemd-timesyncd":     {Label: "systemd NTP Sync", Category: "Sistema"},
	"cron":                  {Label: "Cron Scheduler", Category: "Sistema"},
	"crond":                 {Label: "Cron Scheduler", Category: "Sistema"},
	"rsyslog":               {Label: "Rsyslog", Category: "Sistema"},
	"bacula-fd":             {Label: "Bacula Backup Agent", Category: "Backup"},
	"veeamservice":          {Label: "Veeam Agent for Linux", Category: "Backup"},
	"urbackupclientbackend": {Label: "UrBackup Client", Category: "Backup"},
	"synapseagent":          {Label: "Synapse Admin Agent", Category: "Monitoramento"},

	// --- Windows: Active Directory, DNS, DHCP & Arquivos ---
	"ntds":              {Label: "Active Directory Domain Services (NTDS)", Category: "Diretório/AD"},
	"adws":              {Label: "Active Directory Web Services", Category: "Diretório/AD"},
	"kdc":               {Label: "Kerberos Key Distribution Center", Category: "Diretório/AD"},
	"netlogon":          {Label: "Netlogon", Category: "Diretório/AD"},
	"dfsr":              {Label: "DFS Replication", Category: "Diretório/AD"},
	"dfs":               {Label: "DFS Namespace", Category: "Arquivos"},
	"dns":               {Label: "Windows DNS Server", Category: "Rede/DNS/DHCP"},
	"dhcpserver":        {Label: "Windows DHCP Server", Category: "Rede/DNS/DHCP"},
	"lanmanserver":      {Label: "Windows File Server (SMB)", Category: "Arquivos"},
	"lanmanworkstation": {Label: "Windows Workstation", Category: "Arquivos"},
	"spooler":           {Label: "Print Spooler", Category: "Impressão"},
	"w32time":           {Label: "Windows Time (NTP)", Category: "Sistema"},
	"eventlog":          {Label: "Windows Event Log", Category: "Sistema"},
	"schedule":          {Label: "Task Scheduler", Category: "Sistema"},

	// --- Windows: Acesso Remoto, Web, Banco de Dados, Virtualização & Segurança ---
	"termservice":                   {Label: "Remote Desktop Services (RDP)", Category: "Acesso Remoto"},
	"winrm":                         {Label: "Windows Remote Management (WinRM)", Category: "Acesso Remoto"},
	"sshd_win":                      {Label: "OpenSSH Server (Windows)", Category: "Acesso Remoto"},
	"w3svc":                         {Label: "IIS World Wide Web Publishing", Category: "Web"},
	"was":                           {Label: "IIS Windows Process Activation", Category: "Web"},
	"mssqlserver":                   {Label: "Microsoft SQL Server", Category: "Banco de Dados"},
	"sqlserveragent":                {Label: "SQL Server Agent", Category: "Banco de Dados"},
	"sqlbrowser":                    {Label: "SQL Server Browser", Category: "Banco de Dados"},
	"mssql$sqlexpress":              {Label: "SQL Server Express", Category: "Banco de Dados"},
	"firebirdserverdefaultinstance": {Label: "Firebird SQL Server", Category: "Banco de Dados"},
	"vmms":                          {Label: "Hyper-V Virtual Machine Management", Category: "Virtualização/Containers"},
	"vmcompute":                     {Label: "Hyper-V Host Compute Service", Category: "Virtualização/Containers"},
	"mpssvc":                        {Label: "Windows Defender Firewall", Category: "Segurança"},
	"windefend":                     {Label: "Microsoft Defender Antivirus", Category: "Segurança"},
	"sense":                         {Label: "Microsoft Defender for Endpoint", Category: "Segurança"},
	"veeambackupsvc":                {Label: "Veeam Backup Service", Category: "Backup"},
	"veeamendpointbackupsvc":        {Label: "Veeam Agent for Windows", Category: "Backup"},
	"wbengine":                      {Label: "Windows Server Backup", Category: "Backup"},
	"snmp":                          {Label: "Windows SNMP Service", Category: "Monitoramento"},
	"tailscale":                     {Label: "Tailscale VPN", Category: "Rede/VPN"},
}

// MatchKnownService checks if a service name matches a curated Linux/Windows service (exact or prefix instance).
func MatchKnownService(serviceName string) (KnownServiceSpec, bool) {
	key := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(serviceName), ".service"))
	if key == "" {
		return KnownServiceSpec{}, false
	}
	if spec, ok := knownServicesCatalog[key]; ok {
		return spec, true
	}
	// Strip systemd template suffix (e.g. openvpn-server@client, postgresql@16-main, wg-quick@wg0)
	if idx := strings.Index(key, "@"); idx > 0 {
		base := key[:idx]
		if spec, ok := knownServicesCatalog[base]; ok {
			return spec, true
		}
	}
	// Match named SQL Server / PostgreSQL / MySQL / Tomcat / PHP-FPM / Veeam instances
	switch {
	case strings.HasPrefix(key, "mssql$"):
		return KnownServiceSpec{Label: "SQL Server (" + serviceName + ")", Category: "Banco de Dados"}, true
	case strings.HasPrefix(key, "sqlagent$"):
		return KnownServiceSpec{Label: "SQL Server Agent (" + serviceName + ")", Category: "Banco de Dados"}, true
	case strings.HasPrefix(key, "postgresql"):
		return KnownServiceSpec{Label: "PostgreSQL (" + serviceName + ")", Category: "Banco de Dados"}, true
	case strings.HasPrefix(key, "mysql"):
		return KnownServiceSpec{Label: "MySQL (" + serviceName + ")", Category: "Banco de Dados"}, true
	case strings.HasPrefix(key, "mariadb"):
		return KnownServiceSpec{Label: "MariaDB (" + serviceName + ")", Category: "Banco de Dados"}, true
	case strings.HasPrefix(key, "veeam"):
		return KnownServiceSpec{Label: "Veeam (" + serviceName + ")", Category: "Backup"}, true
	case strings.HasPrefix(key, "wireguardtunnel$"):
		return KnownServiceSpec{Label: "WireGuard Tunnel (" + serviceName + ")", Category: "Rede/VPN"}, true
	}
	return KnownServiceSpec{}, false
}

// EnrichAndSelectServices tags known Linux/Windows services with Category/Known and prioritizes:
// 1) explicitly monitored services, 2) ALL detected known services (running, stopped or failed),
// 3) failed services, 4) up to 40 additional running services.
func EnrichAndSelectServices(byName map[string]ServiceMetric, monitored []string) []ServiceMetric {
	monitoredSet := make(map[string]struct{}, len(monitored))
	for _, m := range monitored {
		k := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(m), ".service"))
		if k != "" {
			monitoredSet[k] = struct{}{}
		}
	}

	// Enrich every discovered entry with known catalog metadata.
	for k, sm := range byName {
		if spec, ok := MatchKnownService(sm.Name); ok {
			sm.Known = true
			sm.Category = spec.Category
			if strings.TrimSpace(sm.DisplayName) == "" {
				sm.DisplayName = spec.Label
			}
			byName[k] = sm
		}
	}

	keys := make([]string, 0, len(byName))
	for k := range byName {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	result := make([]ServiceMetric, 0, 80)
	added := make(map[string]struct{})

	// 1. Explicitly monitored services first.
	for _, k := range keys {
		if _, req := monitoredSet[k]; req {
			result = append(result, byName[k])
			added[k] = struct{}{}
		}
	}
	// 2. All detected known infrastructure services (running, stopped or failed) so admin can select what to monitor.
	for _, k := range keys {
		if _, done := added[k]; done {
			continue
		}
		if byName[k].Known {
			result = append(result, byName[k])
			added[k] = struct{}{}
		}
	}
	// 3. Any failed service.
	for _, k := range keys {
		if _, done := added[k]; done {
			continue
		}
		if byName[k].Status == "failed" {
			result = append(result, byName[k])
			added[k] = struct{}{}
		}
	}
	// 4. Up to 40 additional active services.
	extraActive := 0
	for _, k := range keys {
		if _, done := added[k]; done {
			continue
		}
		if byName[k].Status == "running" && extraActive < 40 {
			result = append(result, byName[k])
			added[k] = struct{}{}
			extraActive++
		}
	}
	return result
}
