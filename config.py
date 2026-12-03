"""Central, frozen experiment configuration.

Everything that affects a reported number lives here so the Module 6 / 7 / 8
reruns use exactly the same protocol as the Module 5 pilot.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA_RAW = ROOT / "data" / "raw" / "MachineLearningCVE"   # CICIDS2017 MachineLearningCSV (not committed)
DATA_PROC = ROOT / "data" / "processed"
ATTACK_STIX = ROOT / "data" / "raw" / "enterprise-attack.json"  # MITRE ATT&CK STIX 2.1 bundle (not committed)
RESULTS = ROOT / "results"
FIGURES = ROOT / "figures"
MODELS = ROOT / "models"

SEED = 42

# ---------------------------------------------------------------- labels ---
# CICIDS2017 raw label -> attack family used in this project.
# Infiltration (36 flows) and Heartbleed (11 flows) are excluded: too few
# examples to build a stratified test set (documented in the report).
FAMILY_MAP = {
    "BENIGN": "BENIGN",
    "DoS Hulk": "DoS", "DoS GoldenEye": "DoS", "DoS slowloris": "DoS", "DoS Slowhttptest": "DoS",
    "DDoS": "DDoS",
    "PortScan": "PortScan",
    "FTP-Patator": "BruteForce", "SSH-Patator": "BruteForce",
    "Web Attack Brute Force": "WebAttack", "Web Attack XSS": "WebAttack", "Web Attack Sql Injection": "WebAttack",
    "Bot": "Bot",
}
FAMILIES = ["BENIGN", "DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Bot"]
ATTACK_FAMILIES = [f for f in FAMILIES if f != "BENIGN"]

# Frozen pilot split: 28 benign + 12 per attack family = 100 records.
PILOT_PER_CLASS = {"BENIGN": 28, **{f: 12 for f in ATTACK_FAMILIES}}
REFERENCE_FRACTION = 0.70   # share of each class used as the "reference/train" partition

# ------------------------------------------------- alert representation ---
# Interpretable features shown to BOTH the baseline and the agent.
ALERT_FEATURES = [
    "Destination Port", "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Mean", "Bwd Packet Length Mean", "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "SYN Flag Count", "PSH Flag Count", "ACK Flag Count", "FIN Flag Count",
    "Init_Win_bytes_forward", "Init_Win_bytes_backward", "Average Packet Size", "Down/Up Ratio",
]
# Short snake_case names used inside prompts / evidence citations.
FEATURE_ALIASES = {
    "Destination Port": "dst_port", "Flow Duration": "flow_duration_us",
    "Total Fwd Packets": "fwd_packets", "Total Backward Packets": "bwd_packets",
    "Total Length of Fwd Packets": "fwd_bytes", "Total Length of Bwd Packets": "bwd_bytes",
    "Fwd Packet Length Mean": "fwd_pkt_len_mean", "Bwd Packet Length Mean": "bwd_pkt_len_mean",
    "Flow Bytes/s": "flow_bytes_per_s", "Flow Packets/s": "flow_packets_per_s",
    "Flow IAT Mean": "flow_iat_mean_us", "SYN Flag Count": "syn_flags", "PSH Flag Count": "psh_flags",
    "ACK Flag Count": "ack_flags", "FIN Flag Count": "fin_flags",
    "Init_Win_bytes_forward": "init_win_fwd", "Init_Win_bytes_backward": "init_win_bwd",
    "Average Packet Size": "avg_packet_size", "Down/Up Ratio": "down_up_ratio",
}
# Percentile bands relative to BENIGN traffic in the reference partition.
LEVELS = [(5, "very_low"), (25, "low"), (75, "typical"), (95, "high"), (101, "very_high")]

# ------------------------------------------------------------------ LLM ---
LLM = {
    "name": "Qwen2.5-3B-Instruct",
    "file": "qwen2.5-3b-instruct-q4_k_m.gguf",
    "hf_repo": "Qwen/Qwen2.5-3B-Instruct-GGUF",
    "quantization": "Q4_K_M",
    "runtime": "llama.cpp via llama-cpp-python 0.3.x, CPU only (2 threads)",
    "n_ctx": 4096,
    "n_threads": 2,
    "temperature": 0.0,
    "seed": SEED,
    "max_tokens_baseline": 220,
    "max_tokens_agent": 260,
}
