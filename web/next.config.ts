import type { NextConfig } from "next";

const config: NextConfig = {
  output: "export",
  trailingSlash: true,
  // This app is the root, whatever lockfiles sit above it.
  turbopack: { root: import.meta.dirname },
};

export default config;
