# Generate a 2048-bit RSA private key (unencrypted)
openssl genrsa -out private-key.pem 512

# Extract the public key and save it to a separate file
openssl rsa -in private-key.pem -pubout -out public-key.pem
