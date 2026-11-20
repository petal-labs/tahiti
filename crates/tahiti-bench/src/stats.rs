use serde::Serialize;

/// Nearest-rank percentiles of one measurement, in its unit.
#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct Distribution {
    pub samples: u32,
    pub min: f64,
    pub p50: f64,
    pub p95: f64,
    pub p99: f64,
    pub max: f64,
}

impl Distribution {
    /// Summarizes samples; an empty set yields all zeros.
    #[must_use]
    pub fn of(samples: &[f64]) -> Self {
        let mut sorted: Vec<f64> = samples
            .iter()
            .copied()
            .filter(|sample| sample.is_finite())
            .collect();
        sorted.sort_by(f64::total_cmp);
        let rank = |percentile: usize| -> f64 {
            if sorted.is_empty() {
                return 0.0;
            }
            let index = (sorted.len() * percentile).div_ceil(100).saturating_sub(1);
            sorted[index.min(sorted.len() - 1)]
        };
        Self {
            samples: u32::try_from(sorted.len()).unwrap_or(u32::MAX),
            min: sorted.first().copied().unwrap_or(0.0),
            p50: rank(50),
            p95: rank(95),
            p99: rank(99),
            max: sorted.last().copied().unwrap_or(0.0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Distribution;

    #[test]
    fn percentiles_are_nearest_rank() {
        let samples: Vec<f64> = (1..=100).map(f64::from).collect();
        let distribution = Distribution::of(&samples);
        assert_eq!(distribution.samples, 100);
        assert_eq!(distribution.min, 1.0);
        assert_eq!(distribution.p50, 50.0);
        assert_eq!(distribution.p95, 95.0);
        assert_eq!(distribution.p99, 99.0);
        assert_eq!(distribution.max, 100.0);

        let small = Distribution::of(&[30.0, 10.0, 20.0]);
        assert_eq!((small.p50, small.p95, small.p99), (20.0, 30.0, 30.0));
        assert_eq!(Distribution::of(&[]).samples, 0);
        assert_eq!(Distribution::of(&[f64::NAN, 5.0]).samples, 1);
    }
}
