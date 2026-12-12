use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pattern {
    bytes: Vec<Option<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsePatternError {
    token: String,
}

impl fmt::Display for ParsePatternError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "invalid pattern token {:?}", self.token)
    }
}

impl std::error::Error for ParsePatternError {}

impl Pattern {
    pub fn parse(input: &str) -> Result<Self, ParsePatternError> {
        input.parse()
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn scan(&self, data: &[u8]) -> Option<usize> {
        if self.is_empty() || data.len() < self.len() {
            return None;
        }
        data.windows(self.len()).position(|window| {
            window
                .iter()
                .zip(&self.bytes)
                .all(|(&actual, expected)| expected.map(|byte| byte == actual).unwrap_or(true))
        })
    }
}

impl FromStr for Pattern {
    type Err = ParsePatternError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let mut bytes = Vec::new();
        for token in input.split_whitespace() {
            if token == "?" || token == "??" {
                bytes.push(None);
                continue;
            }
            let byte = u8::from_str_radix(token, 16).map_err(|_| ParsePatternError {
                token: token.to_owned(),
            })?;
            bytes.push(Some(byte));
        }
        Ok(Self { bytes })
    }
}

#[cfg(test)]
mod tests {
    use super::Pattern;

    #[test]
    fn scans_wildcards() {
        let pattern = Pattern::parse("48 3B 0D ? ? ? ? 0F 84").unwrap();
        let data = [0x90, 0x48, 0x3b, 0x0d, 0xaa, 0xbb, 0xcc, 0xdd, 0x0f, 0x84];
        assert_eq!(pattern.scan(&data), Some(1));
    }

    #[test]
    fn rejects_invalid_tokens() {
        assert!(Pattern::parse("48 nope 0D").is_err());
    }
}
