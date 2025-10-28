import re
import sys
from getpass import getpass


SPECIAL_CHARS = "!@#$%^&*()-_=+[]{}|;:'\",.<>/?`~"
COMMON_PASSWORDS = {
	"password",
	"123456",
	"12345678",
	"123456789",
	"qwerty",
	"abc123",
	"password1",
	"111111",
	"letmein",
	"admin",
	"password123",
}


def assess_password_strength(password: str) -> tuple[str, int, list[str]]:
	"""Assess password and return (label, score_out_of_10, suggestions).

	Rules (simple, not exhaustive):
	- Length points: 8+ (2), 12+ (+1), 16+ (+1)
	- Character variety: lower (1), upper (1), digit (1), special (1)
	- Penalties: contains whitespace (-2), found in common list or trivial pattern (-4)
	- Bonus: no repeated char runs of 3+ (+1)
	"""

	score = 0
	suggestions: list[str] = []
	p = password

	length = len(p)
	if length >= 8:
		score += 2
	if length >= 12:
		score += 1
	if length >= 16:
		score += 1
	if length < 12:
		suggestions.append("Use at least 12 characters.")

	has_lower = any(c.islower() for c in p)
	has_upper = any(c.isupper() for c in p)
	has_digit = any(c.isdigit() for c in p)
	has_special = any(c in SPECIAL_CHARS for c in p)

	if has_lower:
		score += 1
	else:
		suggestions.append("Add lowercase letters.")
	if has_upper:
		score += 1
	else:
		suggestions.append("Add uppercase letters.")
	if has_digit:
		score += 1
	else:
		suggestions.append("Add digits.")
	if has_special:
		score += 1
	else:
		suggestions.append("Add special characters (e.g., !, @, #).")

	if any(c.isspace() for c in p):
		score -= 2
		suggestions.append("Avoid spaces or whitespace.")

	lower_p = p.lower()
	penalty_applied = False
	if lower_p in COMMON_PASSWORDS:
		score -= 4
		penalty_applied = True
		suggestions.append("Do not use common passwords.")

	# Simple sequential or keyboard pattern detection
	sequences = [
		"0123456789",
		"abcdefghijklmnopqrstuvwxyz",
		"qwertyuiop",
		"asdfghjkl",
		"zxcvbnm",
	]
	for seq in sequences:
		if _contains_sequence(lower_p, seq, min_len=4):
			score -= 2
			penalty_applied = True
			suggestions.append("Avoid sequential patterns like 'abcd' or '1234'.")
			break

	# Repeated runs (e.g., aaa, 111)
	if re.search(r"(.)\1{2,}", p):
		suggestions.append("Avoid repeating the same character 3+ times.")
	else:
		score += 1

	# Clamp score to 0..10
	score = max(0, min(10, score))

	label = _score_to_label(score)

	# De-duplicate suggestions while preserving order
	seen = set()
	unique_suggestions = []
	for s in suggestions:
		if s not in seen:
			unique_suggestions.append(s)
			seen.add(s)

	return label, score, unique_suggestions


def _contains_sequence(text: str, sequence: str, min_len: int = 4) -> bool:
	for i in range(0, len(sequence) - min_len + 1):
		segment = sequence[i : i + min_len]
		if segment in text or segment[::-1] in text:
			return True
	return False


def _score_to_label(score: int) -> str:
	if score <= 3:
		return "Weak"
	if score <= 6:
		return "Fair"
	if score <= 8:
		return "Strong"
	return "Very Strong"


def main() -> int:
	print("Password Strength Checker")
	print("-" * 28)
	try:
		choice = input("Show password while typing? [y/N]: ").strip().lower()
		if choice == "y" or choice == "yes":
			password = input("Enter a password to check: ")
		else:
			password = getpass("Enter a password to check: ")
	except (EOFError, KeyboardInterrupt):
		print("\nCancelled.")
		return 1

	if not password:
		print("No password entered.")
		return 1

	label, score, suggestions = assess_password_strength(password)
	print(f"\nStrength: {label} ({score}/10)")
	if suggestions:
		print("Suggestions:")
		for i, s in enumerate(suggestions, 1):
			print(f"  {i}. {s}")
	else:
		print("Looks good! Consider using a password manager to store it securely.")

	return 0


if __name__ == "__main__":
	sys.exit(main())


