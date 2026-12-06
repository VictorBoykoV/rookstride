"""Read-only device-profile export for an already enrolled IKEv2 gateway."""
from rookstride import admin


def export_profile(request):
    allowed = {'action', 'login', 'include_vpn_password', 'name', 'server', 'port', 'mtu'}
    if (set(request) - allowed or request.get('action') != 'profile'
            or request.get('include_vpn_password') is not True):
        raise ValueError('Choose one VPN user to export a device profile')
    return admin.profile(request)


if __name__ == '__main__':
    admin.main(export_profile)
