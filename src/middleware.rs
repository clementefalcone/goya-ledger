use actix_web::{
    dev::{Service, ServiceRequest, ServiceResponse, Transform},
    Error,
};
use std::task::{Context, Poll};
use std::{
    collections::HashMap,
    future::{ready, Future, Ready},
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/**
 * Configuración de rate limiting
 */
#[derive(Clone)]
pub struct RateLimitConfig {
    pub requests_per_minute: u32,
    pub requests_per_hour: u32,
    pub requests_per_second: u32,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        // Allow higher limits via env vars for load testing
        let rpm = std::env::var("RATE_LIMIT_RPM")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(100);
        let rph = std::env::var("RATE_LIMIT_RPH")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(3000);
        let rps = std::env::var("RATE_LIMIT_RPS")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(20);
        RateLimitConfig {
            requests_per_minute: rpm,
            requests_per_hour: rph,
            requests_per_second: rps,
        }
    }
}

/**
 * Información de rate limiting por IP
 */
struct RateLimitInfo {
    minute_requests: Vec<Instant>,
    hour_requests: Vec<Instant>,
}

impl RateLimitInfo {
    fn new() -> Self {
        RateLimitInfo {
            minute_requests: Vec::new(),
            hour_requests: Vec::new(),
        }
    }

    fn cleanup_old_requests(&mut self) {
        let now = Instant::now();
        let minute_ago = now - Duration::from_secs(60);
        let hour_ago = now - Duration::from_secs(3600);

        self.minute_requests.retain(|&time| time > minute_ago);
        self.hour_requests.retain(|&time| time > hour_ago);
    }

    fn check_limit(&mut self, config: &RateLimitConfig) -> bool {
        self.cleanup_old_requests();

        let now = Instant::now();

        if self.minute_requests.len() >= config.requests_per_minute as usize {
            return false;
        }

        if self.hour_requests.len() >= config.requests_per_hour as usize {
            return false;
        }

        self.minute_requests.push(now);
        self.hour_requests.push(now);
        true
    }

    /**
     * Verifica límite con ventana deslizante más estricta para requests rápidos
     */
    fn check_limit_strict(&mut self, config: &RateLimitConfig) -> bool {
        let now = Instant::now();
        let second_ago = now - Duration::from_secs(1);

        let recent_requests: usize = self
            .minute_requests
            .iter()
            .filter(|&&time| time > second_ago)
            .count();

        if recent_requests >= config.requests_per_second as usize {
            return false;
        }

        self.check_limit(config)
    }
}

/**
 * Middleware de rate limiting
 */
/// Maximum tracked IPs before evicting stale entries.
const MAX_TRACKED_IPS: usize = 50_000;

/// Returns adjusted rate limits for write-heavy endpoints (half the baseline).
fn effective_limits(
    config: &RateLimitConfig,
    path: &str,
    method: &actix_web::http::Method,
) -> RateLimitConfig {
    use actix_web::http::Method;
    let is_write_heavy = matches!(*method, Method::POST | Method::PUT | Method::DELETE)
        && (path.contains("/transactions")
            || path.contains("/gateway")
            || path.contains("/contracts")
            || path.contains("/chaincode")
            || path.contains("/evm/deploy")
            || path.contains("/mine"));

    if is_write_heavy {
        RateLimitConfig {
            requests_per_second: (config.requests_per_second / 2).max(1),
            requests_per_minute: (config.requests_per_minute / 2).max(1),
            requests_per_hour: (config.requests_per_hour / 2).max(1),
        }
    } else {
        config.clone()
    }
}

pub struct RateLimitMiddleware {
    config: RateLimitConfig,
    limits: Arc<Mutex<HashMap<String, RateLimitInfo>>>,
}

impl RateLimitMiddleware {
    pub fn new(config: RateLimitConfig) -> Self {
        RateLimitMiddleware {
            config,
            limits: Arc::new(Mutex::new(HashMap::with_capacity(1024))),
        }
    }

    /**
     * Obtiene la IP del cliente desde la request
     */
    fn get_client_ip(req: &ServiceRequest) -> String {
        if let Some(peer_addr) = req.peer_addr() {
            return peer_addr.ip().to_string();
        }
        if let Some(forwarded) = req.headers().get("x-forwarded-for") {
            if let Ok(forwarded_str) = forwarded.to_str() {
                if let Some(ip) = forwarded_str.split(',').next() {
                    return ip.trim().to_string();
                }
            }
        }
        if let Some(real_ip) = req.headers().get("x-real-ip") {
            if let Ok(ip_str) = real_ip.to_str() {
                return ip_str.to_string();
            }
        }
        "127.0.0.1".to_string()
    }
}

impl<S, B> Transform<S, ServiceRequest> for RateLimitMiddleware
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error> + 'static,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type InitError = ();
    type Transform = RateLimitService<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ready(Ok(RateLimitService {
            service,
            config: self.config.clone(),
            limits: self.limits.clone(),
        }))
    }
}

pub struct RateLimitService<S> {
    service: S,
    config: RateLimitConfig,
    limits: Arc<Mutex<HashMap<String, RateLimitInfo>>>,
}

impl<S, B> Service<ServiceRequest> for RateLimitService<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse<B>, Error = Error>,
    S::Future: 'static,
    B: 'static,
{
    type Response = ServiceResponse<B>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;

    fn poll_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(cx)
    }

    fn call(&self, req: ServiceRequest) -> Self::Future {
        log::debug!(
            "[MIDDLEWARE] Request recibida: {} {}",
            req.method(),
            req.path()
        );
        let path = req.path().to_string();
        let method = req.method().clone();
        let ip = RateLimitMiddleware::get_client_ip(&req);
        let limits = self.limits.clone();
        let config = effective_limits(&self.config, &path, &method);
        let fut = self.service.call(req);

        Box::pin(async move {
            // Only health check is exempt from rate limiting
            let is_public = path.starts_with("/api/v1/health");

            if !is_public {
                let mut limits_guard = limits.lock().unwrap_or_else(|e| e.into_inner());

                // Evict stale IPs when table grows too large
                if limits_guard.len() > MAX_TRACKED_IPS {
                    let cutoff = Instant::now() - Duration::from_secs(120);
                    limits_guard
                        .retain(|_, info| info.minute_requests.last().is_some_and(|&t| t > cutoff));
                }

                let rate_limit_info = limits_guard
                    .entry(ip.clone())
                    .or_insert_with(RateLimitInfo::new);

                if !rate_limit_info.check_limit_strict(&config) {
                    drop(limits_guard);
                    return Err(actix_web::error::ErrorTooManyRequests(
                        "Rate limit exceeded",
                    ));
                }

                drop(limits_guard);
            }

            fut.await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::http::Method;

    fn default_config() -> RateLimitConfig {
        RateLimitConfig {
            requests_per_second: 20,
            requests_per_minute: 100,
            requests_per_hour: 3000,
        }
    }

    #[test]
    fn effective_limits_read_path_gets_full_limits() {
        let config = default_config();
        let result = effective_limits(&config, "/api/v1/blocks", &Method::GET);
        assert_eq!(result.requests_per_second, 20);
        assert_eq!(result.requests_per_minute, 100);
        assert_eq!(result.requests_per_hour, 3000);
    }

    #[test]
    fn effective_limits_write_heavy_gets_half() {
        let config = default_config();
        let result = effective_limits(&config, "/api/v1/transactions", &Method::POST);
        assert_eq!(result.requests_per_second, 10);
        assert_eq!(result.requests_per_minute, 50);
        assert_eq!(result.requests_per_hour, 1500);
    }

    #[test]
    fn effective_limits_write_non_heavy_gets_full() {
        let config = default_config();
        let result = effective_limits(&config, "/api/v1/contact", &Method::POST);
        assert_eq!(result.requests_per_second, 20);
        assert_eq!(result.requests_per_minute, 100);
        assert_eq!(result.requests_per_hour, 3000);
    }

    #[test]
    fn effective_limits_gateway_is_write_heavy() {
        let config = default_config();
        let result = effective_limits(&config, "/api/v1/gateway/submit", &Method::POST);
        assert_eq!(result.requests_per_second, 10);
    }

    #[test]
    fn effective_limits_get_on_write_path_is_full() {
        let config = default_config();
        let result = effective_limits(&config, "/api/v1/transactions", &Method::GET);
        assert_eq!(result.requests_per_second, 20);
    }

    #[test]
    fn effective_limits_minimum_is_one() {
        let config = RateLimitConfig {
            requests_per_second: 1,
            requests_per_minute: 1,
            requests_per_hour: 1,
        };
        let result = effective_limits(&config, "/api/v1/transactions", &Method::POST);
        assert_eq!(result.requests_per_second, 1);
        assert_eq!(result.requests_per_minute, 1);
        assert_eq!(result.requests_per_hour, 1);
    }
}
