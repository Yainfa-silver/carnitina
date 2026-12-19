//! Limitadores de tasa por cubo de fichas (token bucket).

use std::time::Instant;

#[derive(Debug, Clone)]
pub struct TokenBucket {
    capacity: f64,
    per_sec: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    pub fn new(capacity: u32, per_sec: f64) -> Self {
        Self {
            capacity: f64::from(capacity),
            per_sec,
            tokens: f64::from(capacity),
            last: Instant::now(),
        }
    }

    pub fn take(&mut self) -> bool {
        self.take_at(Instant::now())
    }

    pub fn take_at(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.per_sec).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn rafaga_se_agota_y_se_recupera() {
        let t0 = Instant::now();
        let mut bucket = TokenBucket::new(3, 1.0);
        assert!(bucket.take_at(t0));
        assert!(bucket.take_at(t0));
        assert!(bucket.take_at(t0));
        assert!(!bucket.take_at(t0));
        assert!(bucket.take_at(t0 + Duration::from_secs(1)));
        assert!(!bucket.take_at(t0 + Duration::from_secs(1)));
    }

    #[test]
    fn no_acumula_mas_que_la_capacidad() {
        let t0 = Instant::now();
        let mut bucket = TokenBucket::new(2, 10.0);
        let later = t0 + Duration::from_secs(60);
        assert!(bucket.take_at(later));
        assert!(bucket.take_at(later));
        assert!(!bucket.take_at(later));
    }
}
