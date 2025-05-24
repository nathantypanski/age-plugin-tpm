
all: build

build: age-plugin-tpm

age-plugin-tpm:
	go build -o age-plugin-tpm ./cmd/age-plugin-tpm

.PHONY: age-plugin-tpm

test:
	go test ./...

integ:
	go build ./cmd/age-plugin-tpm
	./age-plugin-tpm --swtpm -g -o age-identity.txt || true
	./age-plugin-tpm --swtpm -y age-identity.txt > age-recipient.txt
	echo "itworksitworksitworksitworksitworks" | AGE_TPM_SWTPM=1 AGEDEBUG=plugin PATH="${PWD}:${PATH}" age -R ./age-recipient.txt -o test-decrypt.txt
	AGE_TPM_SWTPM=1 AGEDEBUG=plugin PATH="${PWD}:${PATH}" age --decrypt -i ./age-identity.txt -o - test-decrypt.txt
	rm age-*.txt


check:
	staticcheck ./...
	go vet ./...

.PHONY: test

# Integration test with PCR binding
integ-pcr:
	go build ./cmd/age-plugin-tpm
	# Test basic PCR binding
	./age-plugin-tpm --swtpm --pcr 16,17 -g -o age-identity-pcr.txt || true
	./age-plugin-tpm --swtpm -y age-identity-pcr.txt > age-recipient-pcr.txt
	echo "PCR test data" | AGE_TPM_SWTPM=1 AGEDEBUG=plugin PATH="${PWD}:${PATH}" age -R ./age-recipient-pcr.txt -o test-pcr.age
	AGE_TPM_SWTPM=1 AGEDEBUG=plugin PATH="${PWD}:${PATH}" age --decrypt -i ./age-identity-pcr.txt -o - test-pcr.age
	# Test PCR + PIN
	AGE_TPM_PIN=1234 ./age-plugin-tpm --swtpm --pcr 16 --pin -g -o age-identity-pcr-pin.txt || true
	./age-plugin-tpm --swtpm -y age-identity-pcr-pin.txt > age-recipient-pcr-pin.txt
	echo "PCR+PIN test" | AGE_TPM_SWTPM=1 AGEDEBUG=plugin PATH="${PWD}:${PATH}" age -R ./age-recipient-pcr-pin.txt -o test-pcr-pin.age
	AGE_TPM_PIN=1234 AGE_TPM_SWTPM=1 AGEDEBUG=plugin PATH="${PWD}:${PATH}" age --decrypt -i ./age-identity-pcr-pin.txt -o - test-pcr-pin.age
	rm -f age-*.txt test-*.age

# Run PCR-specific tests
test-pcr:
	go test -v ./plugin -run PCR

.PHONY: integ-pcr test-pcr
