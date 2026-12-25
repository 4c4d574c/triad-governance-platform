use std::sync::atomic::{AtomicU64, Ordering};

pub static REQUESTS: AtomicU64 = AtomicU64::new(0);
pub static ERRORS: AtomicU64 = AtomicU64::new(0);
pub static IN_FLIGHT: AtomicU64 = AtomicU64::new(0);

pub fn observe_start() {
    REQUESTS.fetch_add(1, Ordering::Relaxed);
    IN_FLIGHT.fetch_add(1, Ordering::Relaxed);
}

pub fn observe_end(status: u16) {
    IN_FLIGHT.fetch_sub(1, Ordering::Relaxed);
    if status >= 500 {
        ERRORS.fetch_add(1, Ordering::Relaxed);
    }
}

pub fn render() -> String {
    format!(
        "# HELP triad_http_requests_total Total HTTP requests.\n\
         # TYPE triad_http_requests_total counter\n\
         triad_http_requests_total {}\n\
         # HELP triad_http_errors_total Total 5xx responses.\n\
         # TYPE triad_http_errors_total counter\n\
         triad_http_errors_total {}\n\
         # HELP triad_http_in_flight In-flight HTTP requests.\n\
         # TYPE triad_http_in_flight gauge\n\
         triad_http_in_flight {}\n",
        REQUESTS.load(Ordering::Relaxed),
        ERRORS.load(Ordering::Relaxed),
        IN_FLIGHT.load(Ordering::Relaxed)
    )
}
