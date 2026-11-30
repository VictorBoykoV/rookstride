"""Web standalone defaults layered over the pinned shared model."""

import model_common

DIRECT_DNS = "direct-v1"
VLESS_PROTOCOLS = ("xray", "xhttp")


def __getattr__(name):
    return getattr(model_common, name)


def validate(request):
    config = model_common.validate(request)
    if config["protocol"] in VLESS_PROTOCOLS:
        config["dns_transport"] = DIRECT_DNS
    return config


def xray_server(state, dns=None):
    config = model_common.xray_server(state, dns)
    if (state.get("protocol") in VLESS_PROTOCOLS and state.get("dns_transport") == DIRECT_DNS
            and dns and not state.get("pair_dns")):
        outbound = next(item for item in config["outbounds"] if item["tag"] == "filtered-dns")
        # Send the original DNS message so AdGuard controls the reply to every record type.
        outbound.update(protocol="freedom", settings={"redirect": f"{dns['address']}:{dns['dns_port']}"})
    return config
