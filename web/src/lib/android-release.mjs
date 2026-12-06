const repository = "https://github.com/VictorBoykoV/rookstride";
const version = "0.4.0-alpha14";
const assets = `${repository}/releases/download/v${version}`;
const arm64Filename = `rookstride-${version}-arm64.apk`;

export const androidRelease = {
  version,
  repository,
  page: `${repository}/releases/tag/v${version}`,
  arm64: {
    filename: arm64Filename,
    sitePath: `/downloads/${arm64Filename}`,
    github: `${assets}/${arm64Filename}`,
    bytes: 69614562,
    sha256: "139a252f633d36f58e6e15c08f2eb9b88a712608271be24ccd5ade879d3a2d61",
  },
  universal: `${assets}/rookstride-${version}-universal.apk`,
};
