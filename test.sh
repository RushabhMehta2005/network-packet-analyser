#!/bin/bash

# This script sends 8 requests (4 Normal, 4 Attack) from your
# training data to the Go backend to test the ML firewall.

# The target URL for your Go application
URL="http://localhost:8080/your-data-route"

# Set a common Content-Type header
HEADER="Content-Type: application/json"

# ---
# TEST 1: Normal (Label 0), ID 1
# service: "-" -> "unknown"
# ---
echo "---"
echo "Testing Normal Request (ID 1)... [Expected: ACCEPTED]"
curl -X POST "$URL" -H "$HEADER" -d '{
    "dur": 0.121478, "proto": "tcp", "service": "unknown", "state": "FIN", "spkts": 6,
    "rate": 74.08749, "sttl": 252, "dttl": 254, "sload": 14158.94238, "sloss": 0,
    "sinpkt": 24.2956, "sjit": 30.177547, "swin": 255, "tcprtt": 0.0, "synack": 0.0,
    "ackdat": 0.0, "smean": 43, "trans_depth": 0, "ct_srv_src": 1, "ct_dst_ltm": 1,
    "ct_dst_src_ltm": 1, "is_ftp_login": 0, "ct_ftp_cmd": 0, "ct_flw_http_mthd": 0,
    "ct_src_ltm": 1, "is_sm_ips_ports": 0
}'
echo -e "\n"
sleep 1

# ---
# TEST 2: Normal (Label 0), ID 2
# service: "-" -> "unknown"
# ---
echo "---"
echo "Testing Normal Request (ID 2)... [Expected: ACCEPTED]"
curl -X POST "$URL" -H "$HEADER" -d '{
    "dur": 0.649902, "proto": "tcp", "service": "unknown", "state": "FIN", "spkts": 14,
    "rate": 78.473372, "sttl": 62, "dttl": 252, "sload": 8395.112305, "sloss": 2,
    "sinpkt": 49.915, "sjit": 61.426934, "swin": 255, "tcprtt": 0.0, "synack": 0.0,
    "ackdat": 0.0, "smean": 52, "trans_depth": 0, "ct_srv_src": 43, "ct_dst_ltm": 1,
    "ct_dst_src_ltm": 2, "is_ftp_login": 0, "ct_ftp_cmd": 0, "ct_flw_http_mthd": 0,
    "ct_src_ltm": 1, "is_sm_ips_ports": 0
}'
echo -e "\n"
sleep 1

# ---
# TEST 3: Normal (Label 0), ID 3
# service: "-" -> "unknown"
# ---
echo "---"
echo "Testing Normal Request (ID 3)... [Expected: ACCEPTED]"
curl -X POST "$URL" -H "$HEADER" -d '{
    "dur": 1.623129, "proto": "tcp", "service": "unknown", "state": "FIN", "spkts": 8,
    "rate": 14.170161, "sttl": 62, "dttl": 252, "sload": 1572.271851, "sloss": 1,
    "sinpkt": 231.875571, "sjit": 17179.58686, "swin": 255, "tcprtt": 0.111897,
    "synack": 0.061458, "ackdat": 0.050439, "smean": 46, "trans_depth": 0,
    "ct_srv_src": 7, "ct_dst_ltm": 2, "ct_dst_src_ltm": 3, "is_ftp_login": 0,
    "ct_ftp_cmd": 0, "ct_flw_http_mthd": 0, "ct_src_ltm": 2, "is_sm_ips_ports": 0
}'
echo -e "\n"
sleep 1

# ---
# TEST 4: Normal (Label 0), ID 4
# ---
echo "---"
echo "Testing Normal Request (ID 4)... [Expected: ACCEPTED]"
curl -X POST "$URL" -H "$HEADER" -d '{
    "dur": 1.681642, "proto": "tcp", "service": "ftp", "state": "FIN", "spkts": 12,
    "rate": 13.677108, "sttl": 62, "dttl": 252, "sload": 2740.178955, "sloss": 1,
    "sinpkt": 152.876547, "sjit": 259.080172, "swin": 255, "tcprtt": 0.0, "synack": 0.0,
    "ackdat": 0.0, "smean": 52, "trans_depth": 0, "ct_srv_src": 1, "ct_dst_ltm": 2,
    "ct_dst_src_ltm": 3, "is_ftp_login": 1, "ct_ftp_cmd": 1, "ct_flw_http_mthd": 0,
    "ct_src_ltm": 2, "is_sm_ips_ports": 0
}'
echo -e "\n"
sleep 1

# ---
# TEST 5: Attack (Label 1), ID 48933
# ---
echo "---"
echo "Testing Attack Request (ID 48933)... [Expected: REJECTED]"
curl -X POST "$URL" -H "$HEADER" -d '{
    "dur": 0.505999, "proto": "tcp", "service": "http", "state": "FIN", "spkts": 12,
    "rate": 73.12267, "sttl": 62, "dttl": 252, "sload": 12474.33203, "sloss": 2,
    "sinpkt": 45.999909, "sjit": 3178.403187, "swin": 255, "tcprtt": 0.12007,
    "synack": 0.054775, "ackdat": 0.065295, "smean": 72, "trans_depth": 1,
    "ct_srv_src": 1, "ct_dst_ltm": 1, "ct_dst_src_ltm": 1, "is_ftp_login": 0,
    "ct_ftp_cmd": 0, "ct_flw_http_mthd": 1, "ct_src_ltm": 1, "is_sm_ips_ports": 0
}'
echo -e "\n"
sleep 1

# ---
# TEST 6: Attack (Label 1), ID 48934
# ---
echo "---"
echo "Testing Attack Request (ID 48934)... [Expected: REJECTED]"
curl -X POST "$URL" -H "$HEADER" -d '{
    "dur": 1.200935, "proto": "tcp", "service": "smtp", "state": "FIN", "spkts": 118,
    "rate": 125.735364, "sttl": 62, "dttl": 252, "sload": 876623.625, "sloss": 56,
    "sinpkt": 10.264402, "sjit": 1149.133631, "swin": 255, "tcprtt": 0.06592,
    "synack": 0.045141, "ackdat": 0.020779, "smean": 1125, "trans_depth": 0,
    "ct_srv_src": 1, "ct_dst_ltm": 1, "ct_dst_src_ltm": 1, "is_ftp_login": 0,
    "ct_ftp_cmd": 0, "ct_flw_http_mthd": 0, "ct_src_ltm": 1, "is_sm_ips_ports": 0
}'
echo -e "\n"
sleep 1

# ---
# TEST 7: Attack (Label 1), ID 48935
# ---
echo "---"
echo "Testing Attack Request (ID 48935)... [Expected: REJECTED]"
curl -X POST "$URL" -H "$HEADER" -d '{
    "dur": 1.329375, "proto": "tcp", "service": "ftp", "state": "FIN", "spkts": 22,
    "rate": 32.346027, "sttl": 62, "dttl": 252, "sload": 6794.169922, "sloss": 7,
    "sinpkt": 63.303573, "sjit": 3570.238458, "swin": 255, "tcprtt": 0.032471,
    "synack": 0.017267, "ackdat": 0.015204, "smean": 54, "trans_depth": 0,
    "ct_srv_src": 1, "ct_dst_ltm": 1, "ct_dst_src_ltm": 1, "is_ftp_login": 1,
    "ct_ftp_cmd": 1, "ct_flw_http_mthd": 0, "ct_src_ltm": 1, "is_sm_ips_ports": 0
}'
echo -e "\n"
sleep 1

# ---
# TEST 8: Attack (Label 1), ID 48936
# proto: "ospf" -> "other"
# service: "-" -> "unknown"
# ---
echo "---"
echo "Testing Attack Request (ID 48936)... [Expected: REJECTED]"
curl -X POST "$URL" -H "$HEADER" -d '{
    "dur": 1.213061, "proto": "other", "service": "unknown", "state": "INT", "spkts": 28,
    "rate": 22.257743, "sttl": 254, "dttl": 0, "sload": 19230.68945, "sloss": 0,
    "sinpkt": 44.928184, "sjit": 48.961914, "swin": 0, "tcprtt": 0.0, "synack": 0.0,
    "ackdat": 0.0, "smean": 108, "trans_depth": 0, "ct_srv_src": 1, "ct_dst_ltm": 1,
    "ct_dst_src_ltm": 1, "is_ftp_login": 0, "ct_ftp_cmd": 0, "ct_flw_http_mthd": 0,
    "ct_src_ltm": 1, "is_sm_ips_ports": 0
}'
echo -e "\n"
echo "---"
echo "All tests complete."