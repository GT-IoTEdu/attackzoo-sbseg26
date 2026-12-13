import re
ws=[(float(a),float(b),float(c),float(d),t) for a,b,c,d,t in re.findall(r'xMin="([\d.]+)" yMin="([\d.]+)" xMax="([\d.]+)" yMax="([\d.]+)">([^<]*)<',open('p8.html').read())]
UF="AC AL AM AP BA CE DF ES GO MA MG MS MT PA PB PE PI PR RJ RN RO RR RS SC SE SP TO".split()
# header columns: y ~101.9
cols=[(w[0]+w[2])/2 for w in ws if abs(w[1]-101.95)<1 and w[4] in UF]
hdr=[w[4] for w in ws if abs(w[1]-101.95)<1 and w[4] in UF]
assert hdr==UF,hdr
# row labels: x<106, UF text, below header
rows=sorted([( (w[1]+w[3])/2, w[4]) for w in ws if w[0]<106 and w[4] in UF and w[1]>105])
assert [r[1] for r in rows]==UF,[r[1] for r in rows]
M={}
for w in ws:
    if not re.fullmatch(r'\d+',w[4]): continue
    cx=(w[0]+w[2])/2; cy=(w[1]+w[3])/2
    if cx<104 or cx>cols[-1]+8 or cy<rows[0][0]-5 or cy>rows[-1][0]+5: continue
    r=min(range(27),key=lambda i:abs(rows[i][0]-cy)); c=min(range(27),key=lambda j:abs(cols[j]-cx))
    if abs(rows[r][0]-cy)>3 or abs(cols[c]-cx)>5: continue
    assert (r,c) not in M,(r,c,w); M[(r,c)]=int(w[4])
print(len(M))
with open('latencias_rede_ipe.csv','w') as f:
    f.write('de\\para,'+','.join(UF)+'\n')
    for i in range(27): f.write(UF[i]+','+','.join(str(M.get((i,j),'')) for j in range(27))+'\n')
