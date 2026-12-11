// Security headers for every page; API traffic goes to the gateway through a same-origin rewrite, so the browser
// never talks to the gateway directly and no CORS is needed.
const gateway = process.env.METRAS_GATEWAY_URL;
if (!gateway && process.env.NODE_ENV === "production" && process.env.METRAS_BUILD_ONLY !== "1") {
  throw new Error("METRAS_GATEWAY_URL is required");
}

// The Content-Security-Policy with a per-request nonce is set in src/proxy.ts; this fallback covers API and gateway
// responses, which never carry HTML.
const csp = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'";

/** @type {import('next').NextConfig} */
const config = {
  poweredByHeader: false,
  reactStrictMode: true,
  async headers() {
    return [{
      source: "/:path*",
      headers: [
        { key: "X-Frame-Options", value: "DENY" },
        { key: "X-Content-Type-Options", value: "nosniff" },
        { key: "Referrer-Policy", value: "no-referrer" },
        { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
        { key: "Cache-Control", value: "no-store" },
      ],
    }, {
      source: "/(api|gw)/:path*",
      headers: [{ key: "Content-Security-Policy", value: csp }],
    }];
  },
  async rewrites() {
    return gateway ? [{ source: "/gw/v1/:path*", destination: `${gateway}/v1/:path*` }] : [];
  },
};
export default config;
