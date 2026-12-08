export const route = {
  diagram: {
    title: {
      single: "How a one-server VPN connects",
      two: "How a two-server VPN connects",
    },
    vpnKey: "Via your VPN",
    directKey: "Direct connection",
    device: "Your device",
    provider: "Direct route",
    providerAction: "may be blocked",
    entry: "Entry VPS",
    domestic: "In your country",
    server: "Your rented server",
    gateway: "Runs your VPN",
    exit: "Exit VPS",
    abroad: "In another country",
    internet: "Open internet",
    order: "VPN route in order",
    deviceDescription: "Your device.",
    twoEntry: "A rented server in your country receives your connection.",
    singleEntry: "Your rented server runs your VPN.",
    twoExit:
      "The entry server forwards your traffic to a rented server in another country.",
    destination: "Your gateway sends your traffic on to its destination.",
    explore: "Select a point on the map to explore it.",
    close: "Close",
    deviceKinds: "Phone or computer",
    activities: {
      message: "Send a message",
      call: "Make a call",
      book: "Read the news",
      video: "Watch videos",
    },
    details: {
      device:
        "Your connection starts here. Use a phone, laptop or desktop with a compatible VPN client. Give friends and family their own profiles so they can connect from their devices.",
      filter:
        "A network may limit access to a destination. The dotted line shows where the direct request was headed. The red line shows the route through your VPN.",
      single:
        "This is the server you rent. Your VPN tunnel ends here. For a website connection, HTTPS keeps traffic encrypted from your device to the site.",
      entry:
        "Your device connects to this server first. It forwards the connection to your exit server. In this illustration, you rent the entry server in your own country.",
      exit: "Your VPN route ends at this second server. The sites you visit see its address. HTTPS keeps a website connection encrypted from your device to the site.",
      internet:
        "From your VPN gateway, you can reach people, information and services online. What you can reach depends on the service and the networks along the way.",
    },
  },
  guide: {
    title: "Rook’s guide to your connection",
    routeTitle: "Your VPN route",
    expand: "Explore diagram",
    collapse: "Compact view",
    routeBenefit: "A VPN can offer another route to blocked apps and services.",
    stops: { device: "Device", server: "Your server", entry: "Entry VPS", exit: "Exit VPS", internet: "Internet" },
    pickRoute: "Choose your route",
    modes: {
      single: { name: "Single VPN", servers: "One rented server" },
      two: { name: "Double VPN", servers: "Two rented servers" },
    },
    intro: {
      single: "Your device connects to the internet through a server you rent.",
      two: "Here, a server in your country passes your connection to a second server abroad.",
    },
    setup: {
      title: "Set up and share your VPN",
      rent: {
        title: "Choose a server",
        body: "Use an Ubuntu server you already have, or rent one.",
      },
      details: {
        title: "Install the VPN",
        body: "Choose a protocol. Rook installs it on your server.",
      },
      connect: {
        title: "Connect a device",
        body: "Import your VPN profile on a phone, tablet, or computer.",
      },
      invite: {
        title: "Invite someone",
        body: "Create a separate profile for each person you invite.",
      },
    },
  },
};
