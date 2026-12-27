package main

import "strings"

// Bekannte Domains → verständlicher Zweck. Längste passende Endung gewinnt.
var domainPurpose = map[string]string{
	"doubleclick.net": "Advertising", "googlesyndication.com": "Advertising", "adnxs.com": "Advertising", "criteo.com": "Advertising", "criteo.net": "Advertising",
	"taboola.com": "Advertising", "outbrain.com": "Advertising", "rubiconproject.com": "Advertising", "pubmatic.com": "Advertising", "amazon-adsystem.com": "Advertising",
	"adform.net": "Advertising", "smartadserver.com": "Advertising", "googleadservices.com": "Advertising", "ads.linkedin.com": "Advertising",
	"google-analytics.com": "Tracking", "googletagmanager.com": "Tracking", "scorecardresearch.com": "Tracking", "hotjar.com": "Tracking",
	"segment.io": "Tracking", "mixpanel.com": "Tracking", "amplitude.com": "Tracking", "appsflyer.com": "Tracking", "adjust.com": "Tracking",
	"branch.io": "Tracking", "ioam.de": "Tracking", "newrelic.com": "Tracking", "nr-data.net": "Tracking",
	"data.microsoft.com": "Telemetry", "telemetry.microsoft.com": "Telemetry", "telemetry.mozilla.org": "Telemetry",
	"events.data.microsoft.com": "Telemetry", "gvt2.com": "Telemetry", "sentry.io": "Crash reports", "crashlytics.com": "Crash reports",
	"windowsupdate.com": "Updates", "update.microsoft.com": "Updates", "delivery.mp.microsoft.com": "Updates", "gvt1.com": "Updates",
	"download.nvidia.com": "Updates", "swcdn.apple.com": "Updates", "aus5.mozilla.org": "Updates",
	"digicert.com": "Certificate check", "lencr.org": "Certificate check", "pki.goog": "Certificate check", "sectigo.com": "Certificate check", "globalsign.com": "Certificate check",
	"googlevideo.com": "Video", "youtube.com": "Video", "ytimg.com": "Video", "nflxvideo.net": "Video", "netflix.com": "Video", "ttvnw.net": "Video", "twitch.tv": "Video", "vimeo.com": "Video", "zdf.de": "Video", "ard.de": "Video",
	"spotify.com": "Music", "scdn.co": "Music", "spotifycdn.com": "Music",
	"steampowered.com": "Games", "steamcontent.com": "Games", "steamserver.net": "Games", "epicgames.com": "Games", "battle.net": "Games", "ea.com": "Games", "xboxlive.com": "Games", "riotgames.com": "Games",
	"whatsapp.net": "Chat", "whatsapp.com": "Chat", "discord.gg": "Chat", "discord.com": "Chat", "discordapp.com": "Chat", "telegram.org": "Chat", "signal.org": "Chat", "slack.com": "Chat", "teams.microsoft.com": "Chat", "skype.com": "Chat",
	"outlook.com": "Email", "office365.com": "Office", "office.com": "Office", "sharepoint.com": "Office", "gmx.net": "Email", "web.de": "Email", "mail.google.com": "Email",
	"onedrive.com": "Cloud storage", "live.net": "Cloud storage", "dropbox.com": "Cloud storage", "drive.google.com": "Cloud storage", "icloud.com": "Cloud storage",
	"github.com": "Development", "githubusercontent.com": "Development", "npmjs.org": "Development", "pypi.org": "Development", "visualstudio.com": "Development", "nuget.org": "Development", "arduino.cc": "Development",
	"openai.com": "AI service", "chatgpt.com": "AI service", "anthropic.com": "AI service", "claude.ai": "AI service", "huggingface.co": "AI service",
	"akamaiedge.net": "Content delivery", "akamai.net": "Content delivery", "akamaitechnologies.com": "Content delivery", "akadns.net": "Content delivery", "cloudfront.net": "Content delivery", "fastly.net": "Content delivery", "azureedge.net": "Content delivery", "cloudflare.com": "Content delivery", "gstatic.com": "Content delivery", "fbcdn.net": "Content delivery", "msedge.net": "Content delivery",
	"1e100.net": "Google server", "amazonaws.com": "Cloud server", "azure.com": "Cloud server", "googleusercontent.com": "Cloud server", "your-server.de": "Cloud server",
	"dns.google": "Name lookup", "one.one.one.one": "Name lookup", "quad9.net": "Name lookup", "pool.ntp.org": "Clock sync", "time.windows.com": "Clock sync",
	"nabu.casa": "Smart home", "home-assistant.io": "Smart home",
	"msftconnecttest.com": "Connectivity check", "msftncsi.com": "Connectivity check",
}

func purposeOf(host string, port uint16) string {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "fritz.box" || h == "speedport.ip" {
		if port == 53 {
			return portPurpose[53]
		}
		return "Router"
	}
	for h != "" {
		if p, ok := domainPurpose[h]; ok {
			return p
		}
		i := strings.IndexByte(h, '.')
		if i < 0 {
			break
		}
		h = h[i+1:]
	}
	return portPurpose[port]
}

var portPurpose = map[uint16]string{
	20: "File transfer", 21: "File transfer (FTP)", 22: "Remote access (SSH)", 23: "Remote access (Telnet)", 25: "Sending email", 53: "Name lookup",
	67: "Address assignment", 68: "Address assignment", 80: "Website (unencrypted)", 110: "Fetching email", 123: "Clock sync", 135: "Windows services",
	137: "Windows networking", 138: "Windows networking", 139: "Windows file sharing", 143: "Fetching email", 443: "Web service (encrypted)", 445: "Windows file sharing",
	465: "Sending email", 500: "VPN", 546: "Address assignment", 547: "Address assignment", 587: "Sending email", 631: "Printing", 853: "Name lookup (encrypted)", 993: "Fetching email",
	995: "Fetching email", 1194: "VPN", 1400: "Sonos", 1883: "Smart home (MQTT)", 1900: "Device discovery (UPnP)", 3306: "Database (MySQL)", 3389: "Remote desktop",
	3478: "Calls and video (STUN)", 3702: "Device discovery", 4500: "VPN", 5040: "Windows device platform", 5060: "Phone calls (SIP)", 5222: "Chat", 5228: "Push notifications", 5353: "Device discovery (mDNS)",
	5355: "Local name search", 5357: "Windows device discovery", 5432: "Database (PostgreSQL)", 5900: "Remote control (VNC)", 6379: "Database (Redis)", 7680: "Windows update sharing",
	8008: "Chromecast", 8009: "Chromecast", 8080: "Web service", 8123: "Home Assistant", 8443: "Web service (encrypted)", 9100: "Printing", 11434: "Ollama (local AI)", 27017: "Database (MongoDB)", 51820: "VPN (WireGuard)",
}

// Ziel-Ports im Internet, die auf Privat-PCs selten harmlos sind.
var riskyPorts = map[uint16]string{
	23:    "Telnet sends everything unencrypted and is popular with botnets.",
	445:   "Windows file sharing does not belong on the internet. Malware such as WannaCry spreads this way, and sign-in data can leak.",
	1080:  "SOCKS proxy: traffic may be redirected through someone else's computer.",
	1337:  "This port is popular with backdoor programs.",
	3333:  "Crypto miners often use this port.",
	4444:  "Default port of the attack tool Metasploit.",
	5555:  "Port for Android debugging (ADB) and some backdoors.",
	6666:  "Often used by botnets controlled over IRC.",
	6667:  "IRC chat. Known today mainly as a control channel for botnets.",
	9001:  "Typical port of the Tor anonymity network.",
	14444: "Typical port of crypto miners (Monero).",
	31337: "Classic port for backdoor programs.",
	45700: "Typical port of crypto miners.",
}

// Windows-Prozesse, die nur aus dem Windows-Ordner laufen dürfen.
var systemNames = map[string]bool{
	"svchost.exe": true, "lsass.exe": true, "csrss.exe": true, "services.exe": true, "winlogon.exe": true, "wininit.exe": true, "smss.exe": true,
	"explorer.exe": true, "spoolsv.exe": true, "taskhostw.exe": true, "runtimebroker.exe": true, "dwm.exe": true, "conhost.exe": true, "sihost.exe": true,
}

// Bordmittel, die Schadsoftware gern zum Nachladen missbraucht.
var scriptHosts = map[string]string{
	"powershell.exe": "PowerShell", "pwsh.exe": "PowerShell", "wscript.exe": "Windows Script Host", "cscript.exe": "Windows Script Host", "mshta.exe": "HTML application host",
	"rundll32.exe": "Rundll32", "regsvr32.exe": "Regsvr32", "certutil.exe": "Certificate tool", "bitsadmin.exe": "BITS admin tool", "cmd.exe": "Command Prompt",
}
