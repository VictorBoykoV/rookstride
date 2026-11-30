const repository = "https://github.com/VictorBoykoV/rookstride";
const version = "0.4.0-alpha7";
const assets = `${repository}/releases/download/v${version}`;
const arm64Filename = `rookstride-${version}-arm64.apk`;

export const androidRelease = {
  repository,
  page: `${repository}/releases/tag/v${version}`,
  arm64: {
    filename: arm64Filename,
    sitePath: `/downloads/${arm64Filename}`,
    github: `${assets}/${arm64Filename}`,
    bytes: 69592810,
    sha256: "72f5431cf025d9089d3ff4dd02bff23f93dce7c74270c4b2c32d41cfac968579",
  },
  universal: `${assets}/rookstride-${version}-universal.apk`,
};
