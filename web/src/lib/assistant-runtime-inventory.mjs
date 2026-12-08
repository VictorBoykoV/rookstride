const roles = ["entry", "exit"];
const digest = /^(?:sha256:)?[0-9a-f]{64}$/;

export function registerRuntimeInventory(tool, post) {
  tool("vpn_pair_runtime_inventory", "Read verified software fingerprints for the entry and exit of this Double VPN.", true, async () => {
    const report = await post({ action: "pairRuntimeInfo" });
    if (!Array.isArray(report?.readings) || report.readings.length !== roles.length) throw new Error("inventory");
    const readings = roles.map(role => {
      const hashes = report.readings.find(reading => reading?.role === role)?.hashes;
      if (!Array.isArray(hashes) || hashes.length > 8 || !hashes.every(hash => typeof hash === "string" && digest.test(hash)))
        throw new Error("inventory");
      return { role, available: hashes.length > 0, hashes: [...hashes] };
    });
    return { readings };
  });
}
