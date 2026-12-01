# Example config for client/client_pq.py. Copy it, edit it, and pass it with
#   PQ_CLIENT_CONFIG=/path/to/your_copy.py
# The original client/config.py is not used by client_pq.py when this variable is set.
config = {
	"SERVER_IP": "10.0.0.10",              # address of the tunnel server
	"SERVER_PORT": 443,
	"SERVER_HOSTNAME": "strangebit.com",   # must match --server-name used in gen_certs.py / hybrid_cert.py
	"USERNAME": "dmitriy",
	"PASSWORD": "test",
	"TUN_NAME": "tun1",
	"BUFFER_SIZE": 1500,
	"DEFAULT_GW": "10.0.0.1",
	"DNS_SERVER": "10.0.0.1",
	"CA_CERTIFICATE": "./certs/hybrid/rsa2048+falcon512/ca.pem",
	"CLIENT_CERT": "./certs/hybrid/rsa2048+falcon512/client.pem",
	"CLIENT_KEY": "./certs/hybrid/rsa2048+falcon512/client.key",
	"PQ_KEY": "./certs/hybrid/rsa2048+falcon512/client.pqkey",   # client_tpm.pqkey when the key is sealed in the TPM
	"HYBRID_MODE": "both",                 # off | both | pq
	"HYBRID_POLICY": "strict",             # strict | permissive
	"TIMING_LOG": "client_timing.csv"
}
