#!/bin/bash


# Read certificate chain contents
#openssl x509 -in certchain.pem -text

# Generate new self-signed certificate
#openssl req -new -x509 -days 365 -nodes -out certchain.pem -keyout private.pem


# Generate new self-signed certificate
#openssl req -x509 -new -newkey falcon512 -days 365 -nodes -out certchainfalcon512.pem -keyout privatefalcon512.pem

# Generate new self-signed certificate
openssl req -x509 -new -newkey dilithium5 -days 365 -nodes \
    -out certchaindilithium5.pem -keyout privatedilithium5.pem \
    -subj "/C=UZ/ST=Tashkent/L=Tashkent/O=strangebit/OU=IT/CN=strangebit.com/emailAddress=dmitriy.kuptsov@gmail.com"
