//go:build windows

package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"time"
	"unsafe"

	webview2 "github.com/jchv/go-webview2"
	"github.com/jchv/go-webview2/webviewloader"
	"golang.org/x/sys/windows"
)

func msgBox(text string, flags uint32) int32 {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString(windowTitle)
	r, _ := windows.MessageBox(0, t, c, flags)
	return r
}

func main() {
	runtime.LockOSThread()
	demo, hiddenStart, check := false, false, ""
	for _, a := range os.Args[1:] {
		switch {
		case a == "--demo":
			demo = true
		case a == "--tray":
			hiddenStart = true
		case strings.HasPrefix(a, "--selbsttest="):
			check = strings.TrimPrefix(a, "--selbsttest=")
		}
	}
	base, err := os.UserCacheDir() // %LOCALAPPDATA%
	if err != nil {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "NetWatch")
	if demo {
		dir = filepath.Join(base, "NetWatch-Demo")
	}
	_ = os.MkdirAll(dir, 0o755)
	if fi, e := os.Stat(filepath.Join(dir, "netwatch.log")); e == nil && fi.Size() > 1<<20 {
		_ = os.Remove(filepath.Join(dir, "netwatch.log"))
	}
	if lf, e := os.OpenFile(filepath.Join(dir, "netwatch.log"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); e == nil {
		log.SetOutput(lf)
		_ = debug.SetCrashOutput(lf, debug.CrashOptions{})
	}
	if check != "" {
		selfTest(check)
		return
	}

	mn, _ := windows.UTF16PtrFromString(`Local\NetWatch-Einzelinstanz` + map[bool]string{true: "-Demo"}[demo])
	if _, e := windows.CreateMutex(nil, false, mn); e == windows.ERROR_ALREADY_EXISTS {
		cls, _ := windows.UTF16PtrFromString("webview")
		t, _ := windows.UTF16PtrFromString(windowTitle)
		if h, _, _ := pFindWindow.Call(uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(t))); h != 0 {
			pPostMessage.Call(h, wmShowMe, 0, 0)
		}
		return
	}
	if v, e := webviewloader.GetInstalledVersion(); e != nil || v == "" {
		if msgBox("Net Watch needs the Microsoft Edge WebView2 runtime to show its window. It is missing on this PC.\n\nOpen Microsoft's download page?", 0x4|0x30) == 6 {
			verb, _ := windows.UTF16PtrFromString("open")
			u, _ := windows.UTF16PtrFromString("https://developer.microsoft.com/microsoft-edge/webview2/")
			_ = windows.ShellExecute(0, verb, u, nil, nil, 1)
		}
		return
	}

	geo, err := loadGeo()
	if err != nil {
		log.Println("Geo-Daten:", err)
		geo = nil
	}
	var plat Platform
	var wp *winPlatform
	if demo {
		plat = NewSim()
	} else {
		wp = newWinPlatform()
		plat = wp
	}
	eng := NewEngine(plat, geo, dir)
	if wp != nil {
		wp.OnSNI = func(ip netip.Addr, n string) { eng.onSNI(ip, n) }
	}

	// Fenstergröße an Skalierung und Arbeitsfläche anpassen
	dpi := uintptr(96)
	if pDpiForSystem.Find() == nil {
		dpi, _, _ = pDpiForSystem.Call()
	}
	var area struct{ l, t, r, b int32 }
	pSysParams.Call(0x30, 0, uintptr(unsafe.Pointer(&area)), 0)
	ww, hh := int32(1380*int(dpi)/96), int32(880*int(dpi)/96)
	if aw := area.r - area.l; aw > 0 {
		ww, hh = min(ww, aw), min(hh, area.b-area.t)
	}
	wv := webview2.NewWithOptions(webview2.WebViewOptions{DataPath: filepath.Join(dir, "WebView"), AutoFocus: true,
		WindowOptions: webview2.WindowOptions{Title: windowTitle, Width: uint(ww), Height: uint(hh), IconId: 1, Center: true}})
	if wv == nil {
		msgBox("The window could not be opened. Details are in "+filepath.Join(dir, "netwatch.log"), 0x10)
		return
	}
	hwnd := uintptr(wv.Window())
	pSetWindowPos.Call(hwnd, 0, uintptr(area.l+(area.r-area.l-ww)/2), uintptr(area.t+(area.b-area.t-hh)/2), uintptr(ww), uintptr(hh), 0x14)
	wv.SetSize(980*int(dpi)/96, 620*int(dpi)/96, webview2.HintMin)

	quit := func() {}
	t := &tray{tip: windowTitle}
	t.Locked = func() bool { eng.mu.Lock(); defer eng.mu.Unlock(); return eng.lockdown() }
	t.HideOnClose = func() bool { eng.mu.Lock(); defer eng.mu.Unlock(); return eng.st.Settings.Tray }
	t.OnLock = func() {
		on := !t.Locked()
		go func() {
			if _, err := eng.setLock(on); err != nil {
				wv.Dispatch(func() { t.balloon("Lockdown", err.Error(), 2) })
			}
		}()
	}
	t.OnEnd = eng.Stop
	t.OnBalloon = func() { wv.Eval("window.__goto&&__goto('alerts')") }
	quit = func() { t.remove(); wv.Terminate() }
	t.OnQuit = func() { quit() }
	t.attach(hwnd)
	if hiddenStart {
		pShowWindow.Call(hwnd, 0)
	}

	_ = wv.Bind("nwCall", func(id float64, method, params string) {
		if method == "ui.dark" {
			v := uint32(0)
			if params == "true" {
				v = 1
			}
			_ = windows.DwmSetWindowAttribute(windows.HWND(hwnd), 20, unsafe.Pointer(&v), 4)
			return
		}
		go func() {
			defer func() {
				if r := recover(); r != nil {
					log.Printf("Call %s: %v\n%s", method, r, debug.Stack())
				}
			}()
			v, err := eng.Call(method, json.RawMessage(params))
			out := map[string]any{"v": v}
			if err != nil {
				out["e"] = err.Error()
			}
			b, _ := json.Marshal(out)
			js := fmt.Sprintf("__reply(%d,%s)", int64(id), b)
			wv.Dispatch(func() { wv.Eval(js) })
		}()
	})
	eng.OnTick = func(b []byte) {
		wv.Dispatch(func() {
			if t.visible() {
				wv.Eval("window.__tick&&__tick(" + string(b) + ")")
			}
		})
		eng.mu.Lock()
		s := eng.series[len(eng.series)-1]
		eng.mu.Unlock()
		tip := windowTitle + "\nDownload " + human(s[0]) + "/s\nUpload " + human(s[1]) + "/s"
		wv.Dispatch(func() { t.setTip(tip) })
	}
	eng.OnAlert = func(a *Alert) { wv.Dispatch(func() { t.balloon(a.Title, a.Text, a.Sev) }) }

	eng.Start()
	for _, x := range eng.warnings {
		log.Println(x)
	}
	wv.SetHtml(page())
	wv.Run()
	t.remove()
	eng.Stop()
}

func human(n uint64) string {
	f := float64(n)
	for _, u := range []string{"B", "KB", "MB"} {
		if f < 1000 {
			if u == "B" || f >= 100 {
				return fmt.Sprintf("%.0f %s", f, u)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1000
	}
	return fmt.Sprintf("%.1f GB", f)
}

// selfTest prüft lesend alle Windows-Schnittstellen und schreibt einen Bericht.
func selfTest(file string) {
	var b strings.Builder
	p := func(f string, a ...any) { fmt.Fprintf(&b, f+"\r\n", a...) }
	p("Net Watch %s, Selbsttest %s", appVersion, time.Now().Format(time.DateTime))
	v, err := webviewloader.GetInstalledVersion()
	p("WebView2: %s %v", v, err)
	g, err := loadGeo()
	p("Geo-Daten: %v", err)
	w := newWinPlatform()
	var tn, tb, dn int
	var mu = make(chan struct{}, 1)
	pids := map[uint32]int{}
	un := 0
	warn := w.Start(Hooks{Traffic: func(k FlowKey, n uint32, s bool) {
		mu <- struct{}{}
		tn++
		tb += int(n)
		pids[k.PID]++
		w.mu.Lock()
		if !w.local[k.L.Addr()] {
			un++
		}
		w.mu.Unlock()
		<-mu
	}, DNS: func(uint32, string, []netip.Addr, bool) { mu <- struct{}{}; dn++; <-mu }, Blocked: func(BlockedEvent) {}})
	p("Administrator: %v, Warnungen: %v", w.admin, warn)
	cs, err := w.Conns()
	p("Verbindungen: %d %v", len(cs), err)
	seen := map[string]bool{}
	for _, c := range cs {
		pi := w.Proc(c.PID)
		if pi.Path == "" || seen[pi.Path] {
			continue
		}
		seen[pi.Path] = true
		fi := w.File(pi.Path)
		cc, _, org := g.Lookup(c.R.Addr())
		p("  %s | %s | %s | Signatur %d | Symbol %d Byte | Dienste %d | %s %s", pi.Name, fi.Desc, fi.Company, fi.Signed, len(fi.Icon), len(pi.Services), cc, org)
	}
	ip, mac := w.Gateway()
	p("Router erkannt: %v, MAC gelesen: %v, Land: %s", ip != "", mac != "", homeCountry())
	pr, err := w.FwProfiles()
	p("Firewall-Profile: %+v %v", pr, err)
	t0 := time.Now()
	rs, err := w.FwRules()
	p("Firewall-Regeln: %d in %v, Fehler: %v", len(rs), time.Since(t0).Round(time.Millisecond), err)
	pk := 0
	for _, r := range rs {
		if r.Package != "" {
			pk++
		}
	}
	p("  davon für Store-Apps: %d", pk)
	p("Sperrprotokoll aktiv: %v", w.AuditOn())
	time.Sleep(8 * time.Second)
	mu <- struct{}{}
	p("Traffic-Ereignisse in 8 s: %d, %d Byte, %d Prozesse, ohne lokale Adresse: %d, DNS: %d", tn, tb, len(pids), un, dn)
	<-mu
	w.Stop()
	_ = os.WriteFile(file, []byte(b.String()), 0o644)
}
