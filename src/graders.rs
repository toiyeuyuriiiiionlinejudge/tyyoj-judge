use tyyoj_shared::verdict::Verdict;

pub enum GraderType {
    Standard,
    CustomTestlib,
    Interactive,
    Partial,
    Subtask,
    Bridged,
}

pub fn check_output(user_output: &str, expected_output: &str) -> Verdict {
    let clean_user: Vec<&str> = user_output.split_whitespace().collect();
    let clean_expected: Vec<&str> = expected_output.split_whitespace().collect();

    if clean_user == clean_expected {
        Verdict::AC
    } else {
        Verdict::WA
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_standard_checker() {
        assert_eq!(check_output("42", "42"), Verdict::AC);
        assert_eq!(check_output("42\n", "42"), Verdict::AC);
        assert_eq!(check_output("  42  \n  ", "42"), Verdict::AC);
        assert_eq!(check_output("43", "42"), Verdict::WA);
    }
}
