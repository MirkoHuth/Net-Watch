package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Settings struct {
	Theme       string `json:"theme"` // auto, hell, dunkel
	Loopback    bool   `json:"loopback"`
	Notify      string `json:"notify"` // aus, wichtig, alles
	Tray        bool   `json:"tray"`
	ReverseDNS  bool   `json:"reverseDns"`
	Sniff       bool   `json:"sniff"`
	Blocklist   bool   `json:"blocklist"`
	UploadMB    int    `json:"uploadMb"`
	KeepDays    int    `json:"keepDays"`
	AlertNewApp bool   `json:"alertNewApp"`
	HomeCountry string `json:"home"`
}

type AppMem struct {
	First     int64           `json:"first"`
	Name      string          `json:"name"`
	Path      string          `json:"path"`
	Countries map[string]bool `json:"countries,omitempty"`
	MaxUp5    uint64          `json:"maxUp5,omitempty"`
	Trusted   bool            `json:"trusted,omitempty"`
}

type Alert struct {
	ID     int64  `json:"id"`
	Time   int64  `json:"time"`
	Last   int64  `json:"last"`
	Count  int    `json:"count"`
	Sev    int    `json:"sev"` // 0 Info, 1 Hinweis, 2 Warnung, 3 Kritisch
	Kind   string `json:"kind"`
	Title  string `json:"title"`
	Text   string `json:"text"`
	Advice string `json:"advice"`
	App    string `json:"app"`
	Path   string `json:"path"`
	Remote string `json:"remote"`
	Read   bool   `json:"read"`
	Dedup  string `json:"dedup"`
}

type Usage map[string][2]uint64 // Schlüssel → [Empfang, Versand]

type State struct {
	Version  int                `json:"version"`
	Born     int64              `json:"born"`
	Settings Settings           `json:"settings"`
	Apps     map[string]*AppMem `json:"apps"`
	Alerts   []*Alert           `json:"alerts"`
	Hours    map[int64]Usage    `json:"hours"` // Unix-Stunde → App
	Hosts    map[int64]Usage    `json:"hosts"` // Unix-Stunde → Betreiber/Ziel
	Expiry   map[string]int64   `json:"expiry"`
	Gateway  map[string]string  `json:"gateway"`
	NextID   int64              `json:"nextId"`
}

type Store struct {
	dir string
	mu  sync.Mutex
}

func (s *Store) path() string { return filepath.Join(s.dir, "state.json") }

func (s *Store) Load() *State {
	st := &State{}
	b, err := os.ReadFile(s.path())
	if err == nil {
		if json.Unmarshal(b, st) != nil {
			// Beschädigte Datei nicht überschreiben, sondern zur Seite legen
			_ = os.Rename(s.path(), s.path()+".defekt-"+time.Now().Format("20060102-150405"))
			st = &State{}
		}
	}
	if st.Version == 0 {
		st.Version = 2
		st.Born = time.Now().Unix()
		st.Settings = Settings{Theme: "auto", Notify: "wichtig", Tray: true, ReverseDNS: true, UploadMB: 200, KeepDays: 31, AlertNewApp: true}
	}
	if st.Apps == nil {
		st.Apps = map[string]*AppMem{}
	}
	if st.Hours == nil {
		st.Hours = map[int64]Usage{}
	}
	if st.Hosts == nil {
		st.Hosts = map[int64]Usage{}
	}
	if st.Expiry == nil {
		st.Expiry = map[string]int64{}
	}
	if st.Gateway == nil {
		st.Gateway = map[string]string{}
	}
	if st.Version < 2 {
		// Bis 1.0.1 standen deutsche Bezeichnungen in den Messwerten
		ren := map[string]string{"Heimnetz": "Home network", "Sonstige": "Other", "#beendeter prozess": "#ended process"}
		for _, m := range []map[int64]Usage{st.Hours, st.Hosts} {
			for _, u := range m {
				for a, b := range ren {
					if v, ok := u[a]; ok {
						o := u[b]
						u[b] = [2]uint64{o[0] + v[0], o[1] + v[1]}
						delete(u, a)
					}
				}
			}
		}
		delete(st.Apps, "#beendeter prozess")
		st.Version = 2
	}
	return st
}

func (s *Store) Save(b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = os.MkdirAll(s.dir, 0o755)
	tmp := s.path() + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path())
}
