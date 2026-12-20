package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"time"
)

// Define the threshold for reporting iterations
const ReportInterval = 100000

func main() {
	//  Read the public key PEM file
	pubKeyFile, err := os.ReadFile("public-key.pem")
	if err != nil {
		fmt.Printf("Error reading public key file: %v\n", err)
		return
	}

	// Decode the PEM block
	block, _ := pem.Decode(pubKeyFile)
	if block == nil {
		fmt.Println("Failed to decode PEM block.")
		return
	}

	// Parse the public key (handles PKIX and PKCS#1 formats)
	pubKey, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		fmt.Printf("Failed to parse public key: %v\n", err)
		return
	}

	// Type Assert to the specific RSA Public Key struct
	rsaPubKey, ok := pubKey.(*rsa.PublicKey)
	if !ok {
		fmt.Println("Public key is not an RSA key.")
		return
	}

	// Access and print the N and E fields
	N := rsaPubKey.N
	E := rsaPubKey.E

	fmt.Println("--- RSA Public Key Components ---")

	// N is a *big.Int, which we convert to a hexadecimal string for display
	fmt.Printf("Modulus (N) [Hex]: %s\n", N.Text(16))
	fmt.Printf("Modulus (N) [Decimal]: %s\n", N.String())
	fmt.Printf("Modulus Bit Length: %d bits\n", N.BitLen())

	// E is a simple integer
	fmt.Printf("Public Exponent (e) [Decimal]: %d\n", E)

	// Create the channel for reporting iterations
	reportChan := make(chan int)

	// Start the reporting function in a separate goroutine
	go report(reportChan)

	// Switch between algorithms here:
	// FermatFactorization  — simple, fast only when p ≈ q
	// PollardRhoFactorization — O(N^¼), much better for typical RSA keys
	//FermatFactorization(N, E, reportChan)
	PollardRhoFactorization(N, E, reportChan)
}

// report receives iteration counts from a channel and prints progress updates.
func report(c chan int) {
	startTime := time.Now()
	totalChecked := 0

	for count := range c {
		totalChecked += count
		elapsed := time.Since(startTime).Round(time.Second)

		fmt.Printf("Checked %d iterations in total. Elapsed Time: %v\n", totalChecked, elapsed)
	}
}

// FermatFactorization attempts to factor N using Fermat's factorization method.
//
// Core idea: if N = p * q, then N = a² - b² = (a+b)(a-b), so p = a-b, q = a+b.
// We search for an integer 'a' >= ceil(sqrt(N)) such that a² - N is a perfect square.
//
// Complexity: O(|p - q|) iterations — fast when p and q are close to sqrt(N),
// very slow when they are far apart (which is the normal case for secure RSA keys).
func FermatFactorization(N *big.Int, e int, c chan int) {
	// Start 'a' just above the integer square root of N
	a := new(big.Int)
	a.Sqrt(N)

	a2 := new(big.Int) // a²
	b2 := new(big.Int) // b² = a² - N
	b := new(big.Int)  // b  = sqrt(b²), if b² is a perfect square

	localCounter := 0

	// Miller-Rabin rounds for primality check; 40 gives negligible false-positive rate
	const millerRabinRounds = 40

	for {
		// Advance a by 1 and recompute a² and b² = a² - N
		a.Add(a, big.NewInt(1))
		a2.Mul(a, a)
		b2.Sub(a2, N)
		localCounter++

		// Periodically report progress to the caller
		if localCounter >= ReportInterval {
			c <- localCounter
			localCounter = 0
		}

		// Check whether b² is a perfect square; IsPerfectSquare also sets b = floor(sqrt(b²))
		if IsPerfectSquare(b, b2) {
			// N = (a - b)(a + b)  →  p = a - b, q = a + b
			p := new(big.Int).Sub(a, b)
			q := new(big.Int).Add(a, b)

			// Verify p is a non-trivial prime factor (q follows automatically if p * q == N)
			if p.Cmp(big.NewInt(1)) > 0 && p.ProbablyPrime(millerRabinRounds) {
				fmt.Printf("\n!!! RSA FACTORIZATION SUCCESS (Fermat) !!!\n")
				fmt.Printf("Factor p: %s\n", p.String())
				fmt.Printf("Factor q: %s\n", q.String())
				return
			}
		}
	}
}

// PollardRhoFactorization attempts to factor N using Pollard's rho algorithm.
//
// Core idea: generate a pseudo-random sequence x₀, x₁, x₂, … in ℤ/Nℤ via the
// recurrence  xᵢ₊₁ = xᵢ² + c  (mod N).  By the birthday paradox, two elements
// in the sequence will collide mod p (a hidden factor of N) long before they
// collide mod N — roughly after O(p^½) ≈ O(N^¼) steps.
//
// Floyd's cycle detection (tortoise & hare) finds that collision without storing
// the whole sequence: the tortoise advances one step per iteration, the hare two.
// Once gcd(|tortoise - hare|, N) > 1 we have found a factor.
//
// Complexity: O(N^¼) expected — dramatically faster than Fermat for typical RSA keys.
func PollardRhoFactorization(N *big.Int, e int, c chan int) {
	// Miller-Rabin rounds for primality check
	const millerRabinRounds = 40

	one := big.NewInt(1)

	// Try different starting constants c until we find a factor.
	// (Some values of c can lead to degenerate cycles that never find a factor.)
	for startC := int64(1); ; startC++ {
		cVal := big.NewInt(startC)

		// f(x) = x² + c  (mod N)
		f := func(x *big.Int) *big.Int {
			result := new(big.Int)
			result.Mul(x, x)
			result.Add(result, cVal)
			result.Mod(result, N)
			return result
		}

		// Tortoise starts at x=2, hare starts one step ahead
		tortoise := big.NewInt(2)
		hare := f(tortoise)
		d := new(big.Int)

		localCounter := 0

		for {
			// Advance tortoise one step, hare two steps (Floyd's cycle detection)
			tortoise = f(tortoise)
			hare = f(f(hare))
			localCounter++

			if localCounter >= ReportInterval {
				c <- localCounter
				localCounter = 0
			}

			// d = gcd(|tortoise - hare|, N)
			d.Sub(tortoise, hare)
			d.Abs(d)
			d.GCD(nil, nil, d, N)

			if d.Cmp(one) == 0 {
				// No useful factor yet; keep advancing the sequence
				continue
			}
			if d.Cmp(N) == 0 {
				// Degenerate cycle — retry with a different constant c
				break
			}

			// d is a non-trivial factor of N
			p := new(big.Int).Set(d)
			q := new(big.Int).Div(N, d)

			if p.ProbablyPrime(millerRabinRounds) && q.ProbablyPrime(millerRabinRounds) {
				fmt.Printf("\n!!! RSA FACTORIZATION SUCCESS (Pollard's Rho) !!!\n")
				fmt.Printf("Factor p: %s\n", p.String())
				fmt.Printf("Factor q: %s\n", q.String())
				return
			}
		}
	}
}

func IsPerfectSquare(z *big.Int, n *big.Int) bool {
	// 1. Calculate the integer square root: z = floor(sqrt(n))
	z.Sqrt(n)

	// A new big.Int to store the square of the result (z_sq = z * z)
	zSq := new(big.Int)

	// 2. Square the result: zSq = z * z
	zSq.Mul(z, z)

	// 3. Compare the squared result with the original number
	// Cmp() returns 0 if the two numbers are equal.
	return zSq.Cmp(n) == 0
}
