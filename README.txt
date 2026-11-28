DS2 Seamless Co-op - public test build

Validated game EXE SHA-256:
A148B82F85D1CEA1749E627A9477A8B85BA787B8D5C888801F1326E6CD1BB2CF

Gameplay DLL SHA-256:
CD46CEC63A0995899B98113D49519EA5C37656544EAFBC77D8C690616AA15F70

Shim DLL SHA-256:
D4C0515B929CC5EF475E8809215E05D0045395875DF3F86F856182AD99D9F0F9

Install on every client:
1. Copy every file in this folder next to DarkSoulsII.exe. Back up originals.
2. Launch DarkSoulsII.exe. Open the menu with F1.

Host/server:
- Run Server.exe built from source/ with patches/ds3os-ds2-changes.patch applied.
- Keep WebUI/ next to Server.exe or socket binding silently fails.
- Allow TCP 50031 and 50000, UDP 50010.
- Use the private.key that matches ds2net_rsa.pub.
- Clients must join the same ZeroTier network.

Client ds2net.ini with real Steam:
[ds2net]
login_ip = HOST_ZEROTIER_IP
login_port = 50031
hook_dns = 1
real_dll = steam_api64_org.dll
log_packets = 1
server_ip = HOST_ZEROTIER_IP
relay_port = 27080
log_calls = 1
fake_steam = 0

Steam must be running and logged in. steam_appid.txt must contain 480.

Client ds2net.ini for fake-Steam testing:
Same as above, but:
fake_steam = 1
fake_steam_id = 0x0110000100000002

Use a unique fake_steam_id per friend. Steam does not need to be running in this mode. Keep the host at fake_steam = 0.

Beta status: barely functional. Real-Steam clients need Steam open and initialized; clients without usable Steam can use fake mode. If you do not port forward, use a ZeroTier network so clients can reach the host IP.

Files:
- dinput8.dll: gameplay mod
- ds2_seamless_coop.ini: tested settings
- ds2net.ini, steam_appid.txt, steam_api64.dll, steam_api64_org.dll, ds2net_rsa.pub: proxy/fake shim files
- source/: full source, shim source, ds3os patch, and build scripts

Rebuilding requires VS 2022 C++ build tools; the shim requires MinGW-w64.
