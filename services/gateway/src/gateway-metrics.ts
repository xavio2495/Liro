import type { Metrics } from "@liro/service-kit";

export function describeGatewayMetrics(m: Metrics): void {
  m.describe(
    "liro_gateway_http_requests_total",
    "counter",
    "HTTP requests by route template and status class",
  );
  m.describe("liro_gateway_errors_total", "counter", "API errors by code");
  m.describe("liro_gateway_uploads_started_total", "counter", "Uploads accepted at init");
  m.describe("liro_gateway_blobs_completed_total", "counter", "Blobs that reached ready");
  m.describe("liro_gateway_downloads_total", "counter", "Counted download sessions");
  m.describe("liro_gateway_blobs_expired_total", "counter", "Blobs deleted by the sweeper");
  m.describe(
    "liro_gateway_docs_anchored_total",
    "counter",
    "docId registrations that flipped to anchored",
  );
  m.describe("liro_gateway_outbox_delivered_total", "counter", "Events delivered to the relay");
  m.describe(
    "liro_gateway_outbox_failures_total",
    "counter",
    "Failed delivery attempts to the relay",
  );
  m.describe("liro_gateway_outbox_pending", "gauge", "Events waiting for delivery");
  m.describe("liro_gateway_sweep_seconds", "gauge", "Duration of the last background pass");
  m.describe("liro_gateway_stored_bytes", "gauge", "Bytes held, by lifecycle class");
}
