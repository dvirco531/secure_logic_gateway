use thiserror::Error;

/// Validation errors that can occur while checking a password.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ValidationError {
    #[error("Error: password length is invalid: {0}")]
    InvalidPasswordLength(usize),

    #[error("Error: password does not contain a lowercase letter")]
    InvalidPasswordLittleChar,

    #[error("Error: password does not contain an uppercase letter")]
    InvalidPasswordBigChar,

    #[error("Error: password does not contain a number")]
    InvalidPasswordNoNumbers,
}

const PASSWORD_MINIMUM_LENGTH: usize = 8;
const PASSWORD_MAXIMUM_LENGTH: usize = 16;

/// Validates a password.
///
/// Returns `Ok(())` if the password is valid, otherwise returns a specific
/// [`ValidationError`].
pub fn validate_password(password: &str) -> Result<(), ValidationError> {
    if !(PASSWORD_MINIMUM_LENGTH..=PASSWORD_MAXIMUM_LENGTH).contains(&password.len()) {
        return Err(ValidationError::InvalidPasswordLength(password.len()));
    }

    if password.chars().all(|c|  c.is_ascii_uppercase()) {
        return Err(ValidationError::InvalidPasswordLittleChar);
    }

    if password.chars().all(|c| c.is_ascii_lowercase()) {
        return Err(ValidationError::InvalidPasswordBigChar);
    }

    if !password.chars().any(|c| c.is_ascii_digit()) {
        return Err(ValidationError::InvalidPasswordNoNumbers);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_matches::assert_matches;

    #[test]
    fn password_invalid_length() {
        assert_matches!(
            validate_password("1"),
            Err(ValidationError::InvalidPasswordLength(_))
        );

        assert_matches!(
            validate_password("aaaaaaaaaaaaaaaaaaaaaaaaaa"),
            Err(ValidationError::InvalidPasswordLength(_))
        );
    }

    #[test]
    fn password_invalid_cases() {
        assert_matches!(
            validate_password("aaaaaaaa"),
            Err(ValidationError::InvalidPasswordBigChar)
        );

        assert_matches!(
            validate_password("AAAAAAAA"),
            Err(ValidationError::InvalidPasswordLittleChar)
        );
    }

    #[test]
    fn password_invalid_no_numbers() {
        assert_matches!(
            validate_password("Aaaaaaaa"),
            Err(ValidationError::InvalidPasswordNoNumbers)
        );
    }

    #[test]
    fn password_valid() {
        assert_eq!(validate_password("Aaaaaaa1"), Ok(()));
    }
}
