
from password_checker import (
    check_length, check_digit, check_username,
    check_rotation, check_breach, known_breached, policy
)

# -------------------------
# check_length tests
# -------------------------

length_ok, verdict = check_length("abcd", policy)
assert length_ok == False
print("PASS: check_length correctly identified weak password")

length_ok, verdict = check_length("abcdefghijklmnop", policy)
assert length_ok == True
print("PASS: check_length correctly identified strong password")

# -------------------------
# check_digit tests
# -------------------------

assert check_digit("password") == False
print("PASS: check_digit correctly returned False for password with no digits")

assert check_digit("passw0rd") == True
print("PASS: check_digit correctly returned True for password containing a digit")

# -------------------------
# check_username tests
# -------------------------

assert check_username("katelyn", "katelyn") == False
print("PASS: check_username correctly returned False when password matches username")

assert check_username("securepass", "katelyn") == True
print("PASS: check_username correctly returned True when password differs from username")

# -------------------------
# check_rotation tests
# -------------------------

rotation_ok, verdict = check_rotation(18, policy)
assert rotation_ok == False
print("PASS: check_rotation correctly returned False for 18-month interval")

rotation_ok, verdict = check_rotation(6, policy)
assert rotation_ok == True
print("PASS: check_rotation correctly returned True for 6-month interval")

# -------------------------
# check_breach tests
# -------------------------

assert check_breach("password123", known_breached) == False
print("PASS: check_breach correctly flagged breached password")

assert check_breach("MySecurePass!2024", known_breached) == True
print("PASS: check_breach correctly accepted safe password")

# -------------------------
# Week 06 policy tests
# -------------------------

assert policy["strong_length"] == 15
print("PASS: policy strong_length is correct")

assert "require_digit" in policy
print("PASS: policy contains require_digit")

print("----------------------------------------")
print("All tests passed.")
