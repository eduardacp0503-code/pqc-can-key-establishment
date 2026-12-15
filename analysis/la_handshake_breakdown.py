import csv, sys
r = list(csv.DictReader(open(sys.argv[1])))
hs = [int(x) for x in sys.argv[2].split(',')]; dec = [int(x) for x in sys.argv[3].split(',')]
E = lambda x: float(x['sof_us']) + float(x['frame_to_eof_us'])
for t in range(len(hs)):
    f = r[48*t:48*t+48]; s = float(f[0]['sof_us']); e = E(f[47]); e1 = E(f[30]); c0 = float(f[31]['sof_us'])
    print(f"hs{t}: PK+SIG {e1-s:6.0f}  gap {c0-e1:6.0f}  CT {e-c0:6.0f}  span {e-s:6.0f}  hs_us {hs[t]}  resto {hs[t]-(e-s)-dec[t]:5.0f}")
