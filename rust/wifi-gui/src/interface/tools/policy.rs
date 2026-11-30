#[derive(PartialEq, Clone, Copy)]
pub enum Spaces {
    Allow,
    Require,
    Block,
}

pub struct Policy {
    pub min: usize,
    pub max: usize,
    pub spaces: Spaces,
    pub lower: bool,
    pub upper: bool,
    pub digit: bool,
    pub symbol: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            min: 12,
            max: 128,
            spaces: Spaces::Allow,
            lower: false,
            upper: false,
            digit: false,
            symbol: false,
        }
    }
}

impl Policy {
    pub fn checks(&self, sample: &str) -> Vec<(String, bool)> {
        let length = sample.chars().count();
        let mut checks = vec![(
            format!("{length} characters (allowed {}–{})", self.min, self.max),
            (self.min..=self.max).contains(&length),
        )];
        match self.spaces {
            Spaces::Allow => {}
            Spaces::Require => checks.push((
                "Contains whitespace".into(),
                sample.chars().any(char::is_whitespace),
            )),
            Spaces::Block => checks.push((
                "Contains no whitespace".into(),
                !sample.chars().any(char::is_whitespace),
            )),
        }
        for (enabled, label, found) in [
            (
                self.lower,
                "Lowercase letter",
                sample.chars().any(char::is_lowercase),
            ),
            (
                self.upper,
                "Uppercase letter",
                sample.chars().any(char::is_uppercase),
            ),
            (
                self.digit,
                "Digit (0–9)",
                sample.bytes().any(|c| c.is_ascii_digit()),
            ),
            (
                self.symbol,
                "Symbol",
                sample
                    .chars()
                    .any(|c| !c.is_alphanumeric() && !c.is_whitespace() && !c.is_control()),
            ),
        ] {
            if enabled {
                checks.push((label.into(), found));
            }
        }
        checks
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unicode_length_and_separate_whitespace_and_symbol_checks() {
        let mut policy = Policy {
            min: 5,
            max: 5,
            spaces: Spaces::Require,
            lower: true,
            upper: true,
            digit: true,
            symbol: true,
        };
        assert!(policy.checks("Éa 2!").iter().all(|(_, ok)| *ok));
        assert!(!policy.checks("Éa 2 ").last().unwrap().1);
        policy.spaces = Spaces::Block;
        assert!(!policy.checks("Éa 2!")[1].1);
        assert!(!policy.checks("Éa2!")[0].1);
    }
}
