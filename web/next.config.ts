import type { NextConfig } from "next";

const config: NextConfig = {
  output: "export",
  trailingSlash: true,
  // Empty serves from the root. To serve from a subfolder, build with
  // BASE_PATH=/attack-replay (leading slash, no trailing slash).
  basePath: process.env.BASE_PATH ?? "",
  // This app is the root, whatever lockfiles sit above it.
  turbopack: { root: import.meta.dirname },
};

export default config;
