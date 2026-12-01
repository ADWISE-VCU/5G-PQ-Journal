# Example config for server/server_pq.py. Copy it, edit it, and pass it with
#   PQ_SERVER_CONFIG=/path/to/your_copy.py
# The original server/config.py is not used by server_pq.py when this variable is set.
config = {
	"TUN_ADDRESS": "10.99.0.1",
	"TUN_NETMASK": "255.255.255.0",
	"LISTEN_ADDRESS": "0.0.0.0",
	"LISTEN_PORT": 443,
	"TUN_NAME": "tun0",
	"TUN_MTU": 1500,
	"BUFFER_SIZE": 1500,
	"CERTIFICATE_CHAIN": "./certs/hybrid/rsa2048+falcon512/server.pem",
	"PRIVATE_KEY": "./certs/hybrid/rsa2048+falcon512/server.key",
	"CA_CERTIFICATE": "./certs/hybrid/rsa2048+falcon512/ca.pem",
	"PQ_KEY": "./certs/hybrid/rsa2048+falcon512/server.pqkey",
	"AK_REGISTRY": "./certs/hybrid/rsa2048+falcon512/ak_registry.json",   # attestation keys accepted from clients
	"HYBRID_MODE": "both",
	"HYBRID_POLICY": "strict",
	"ATTEST": "off",                       # off | required (required needs the client key in the TPM)
	"SALT": "WH!{*ewP]x}0RHoP9k|nu_L(R9jm*/:i"   # same SALT as the original server/config.py
}
