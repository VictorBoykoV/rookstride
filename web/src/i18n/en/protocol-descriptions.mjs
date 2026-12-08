export const protocolSummaries = {
  awg: "Lightweight UDP VPN with traffic obfuscation.",
  openvpn: "Certificate-based VPN over TCP.",
  ikev2: "IPsec VPN with a username and password.",
  xray: "VLESS with REALITY over TCP.",
  xhttp: "VLESS with REALITY over a different HTTP transport.",
  hysteria2: "QUIC over UDP with optional traffic obfuscation.",
  outline: "Shadowsocks carried inside a secure WebSocket.",
  shadowsocks: "Shadowsocks with a compatible secure WebSocket transport.",
  trusttunnel: "An authenticated tunnel over HTTP/2.",
  naive: "A web-style tunnel using Chromium networking and HTTP/2.",
};

export const protocolDetails = {
  awg: "AmneziaWG uses generated device keys and changes how its traffic looks. It needs UDP access and, on an entry server, a compatible 3.1 client.",
  openvpn: "OpenVPN uses a certificate and key for each device. It has broad client support. TCP performance can vary on unstable connections.",
  ikev2: "IKEv2 checks a server certificate and connects over UDP ports 500 and 4500. Some networks restrict these ports.",
  xray: "VLESS TCP uses REALITY server authentication and generated access keys. It is an alternative when UDP connections are unreliable.",
  xhttp: "VLESS XHTTP carries traffic over HTTP requests with REALITY authentication. It uses a different connection profile from VLESS TCP.",
  hysteria2: "Hysteria 2 uses QUIC and a verified server certificate. The network needs to allow UDP for the connection.",
  outline: "This option uses the Outline SDK and Shadowsocks over TLS WebSockets. It supports the packet transport used by Rookstride.",
  shadowsocks: "This option uses Shadowsocks over TLS WebSockets with a v2ray-plugin-compatible TCP path. Rookstride’s profile supports its additional UDP packet transport.",
  trusttunnel: "TrustTunnel carries TCP and UDP over authenticated HTTP/2. It can help when UDP cannot reach the VPN server directly.",
  naive: "NaïveProxy uses Chromium’s Cronet stack to carry traffic over authenticated HTTP/2 with a verified server certificate.",
};
