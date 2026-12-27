// Erzeugt ui/world.js: Weltkarte (Natural Earth, gemeinfrei) als SVG-Pfade.
import fs from 'fs';import {createRequire} from 'module';
const [,, mods, out]=process.argv;const require=createRequire(mods+'/x.js');
const topo=require('topojson-client'),iso=require('i18n-iso-countries');
const {geoNaturalEarth1,geoPath,geoCentroid,geoArea}=await import(mods+'/node_modules/d3-geo/dist/d3-geo.mjs');
const load=n=>{const t=JSON.parse(fs.readFileSync(`${mods}/node_modules/world-atlas/countries-${n}.json`));return topo.feature(t,t.objects.countries).features};
const p=geoNaturalEarth1().scale(186).translate([485,268]),path=geoPath(p).digits(1),W={},C={};
for(const f of load('110m')){const c=iso.numericToAlpha2(f.id);if(c==='AQ')continue;const d=path(f);if(d)W[c||f.properties.name]=d}
for(const f of load('50m')){const c=iso.numericToAlpha2(f.id);if(!c)continue;
 let g=f;if(f.geometry.type==='MultiPolygon'){g=f.geometry.coordinates.map(x=>({type:'Polygon',coordinates:x})).sort((a,b)=>geoArea(b)-geoArea(a))[0]}
 C[c]=p(geoCentroid(g)).map(v=>+v.toFixed(1))}
fs.writeFileSync(out,`const WORLD=${JSON.stringify(W)};\nconst CENTER=${JSON.stringify(C)};\n`);
console.log(Object.keys(W).length,Object.keys(C).length,C.DE,C.US,C.SG);
