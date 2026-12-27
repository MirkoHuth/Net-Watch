// geogen erzeugt geo.bin.gz aus den gemeinfreien (PDDL) CSV-Dateien von
// ip-location-db (npm: @ip-location-db/geo-whois-asn-country, iptoasn-asn).
// Aufruf: go run ./tools/geogen <ordner mit beiden Paketen> geo.bin.gz
package main

import (
	"bufio"
	"compress/gzip"
	"encoding/binary"
	"encoding/csv"
	"io"
	"math/big"
	"os"
	"path/filepath"
)

type seg struct {
	start uint64
	val   uint32
}

func load(path string, v6 bool, id func([]string) uint32) []seg {
	f, err := os.Open(path)
	if err != nil {
		panic(err)
	}
	defer f.Close()
	r := csv.NewReader(bufio.NewReader(f))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	num := func(s string, end bool) uint64 {
		b, _ := new(big.Int).SetString(s, 10)
		if v6 {
			b.Rsh(b, 64)
		}
		return b.Uint64()
	}
	var out []seg
	next := uint64(0)
	add := func(s uint64, v uint32) {
		if n := len(out); n > 0 && out[n-1].val == v {
			return
		} else if n > 0 && out[n-1].start == s {
			out[n-1].val = v
			return
		}
		out = append(out, seg{s, v})
	}
	add(0, 0)
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			panic(err)
		}
		a, b := num(rec[0], false), num(rec[1], true)
		if a < next {
			if b < next {
				continue
			}
			a = next
		}
		if a > next {
			add(next, 0)
		}
		add(a, id(rec[2:]))
		next = b + 1
	}
	add(next, 0)
	return out
}

func main() {
	src, dst := os.Args[1], os.Args[2]
	ccs := []string{""}
	ccIdx := map[string]uint32{"": 0}
	orgs := []string{""}
	asns := []uint32{0}
	orgIdx := map[string]uint32{}
	cc := func(r []string) uint32 {
		if i, ok := ccIdx[r[0]]; ok {
			return i
		}
		ccIdx[r[0]] = uint32(len(ccs))
		ccs = append(ccs, r[0])
		return uint32(len(ccs) - 1)
	}
	as := func(r []string) uint32 {
		if i, ok := orgIdx[r[0]]; ok {
			return i
		}
		n, _ := new(big.Int).SetString(r[0], 10)
		orgIdx[r[0]] = uint32(len(orgs))
		orgs = append(orgs, r[1])
		asns = append(asns, uint32(n.Uint64()))
		return uint32(len(orgs) - 1)
	}
	g, i := filepath.Join(src, "geo-whois-asn-country", "geo-whois-asn-country-ipv"), filepath.Join(src, "iptoasn-asn", "iptoasn-asn-ipv")
	tabs := [][]seg{load(g+"4-num.csv", false, cc), load(g+"6-num.csv", true, cc), load(i+"4-num.csv", false, as), load(i+"6-num.csv", true, as)}

	f, _ := os.Create(dst)
	z, _ := gzip.NewWriterLevel(f, 9)
	w := bufio.NewWriter(z)
	uv := func(v uint64) { var b [10]byte; w.Write(b[:binary.PutUvarint(b[:], v)]) }
	str := func(s string) { uv(uint64(len(s))); w.WriteString(s) }
	uv(uint64(len(ccs)))
	for _, c := range ccs {
		str(c)
	}
	uv(uint64(len(orgs)))
	for k, o := range orgs {
		uv(uint64(asns[k]))
		str(o)
	}
	for _, t := range tabs {
		uv(uint64(len(t)))
		// Spaltenweise: komprimiert deutlich besser
		p := uint64(0)
		for _, s := range t {
			uv(s.start - p)
			p = s.start
		}
		for _, s := range t {
			uv(uint64(s.val))
		}
		println(len(t))
	}
	w.Flush()
	z.Close()
	f.Close()
}
