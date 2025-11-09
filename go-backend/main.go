package main

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"time"
)

// The URL for the *internal* Python model server
const pythonServiceURL = "http://localhost:8081/predict"

// httpClient for internal requests, with a timeout
var httpClient = &http.Client{
	Timeout: 5 * time.Second,
}

// IncomingRequest maps to the *26 original features* in the request JSON
type IncomingRequest struct {
	Dur             float64 `json:"dur"`
	Spkts           float64 `json:"spkts"`
	Rate            float64 `json:"rate"`
	Sttl            float64 `json:"sttl"`
	Dttl            float64 `json:"dttl"`
	Sload           float64 `json:"sload"`
	Sloss           float64 `json:"sloss"`
	Sinpkt          float64 `json:"sinpkt"`
	Sjit            float64 `json:"sjit"`
	Swin            float64 `json:"swin"`
	Tcprtt          float64 `json:"tcprtt"`
	Synack          float64 `json:"synack"`
	Ackdat          float64 `json:"ackdat"`
	Smean           float64 `json:"smean"`
	TransDepth      float64 `json:"trans_depth"`
	CtSrvSrc        float64 `json:"ct_srv_src"`
	CtDstLtm        float64 `json:"ct_dst_ltm"`
	CtDstSrcLtm     float64 `json:"ct_dst_src_ltm"`
	IsFtpLogin      float64 `json:"is_ftp_login"`
	CtFtpCmd        float64 `json:"ct_ftp_cmd"`
	CtFlwHttpMthd float64 `json:"ct_flw_http_mthd"`
	CtSrcLtm        float64 `json:"ct_src_ltm"`
	IsSmIpsPorts  float64 `json:"is_sm_ips_ports"`
	Proto           string  `json:"proto"`   // e.g., "tcp", "udp", "other"
	Service         string  `json:"service"` // e.g., "http", "dns", "unknown"
	State           string  `json:"state"`   // e.g., "FIN", "INT", "no"
}

// PredictionResponse maps to the JSON response from the Python server
type PredictionResponse struct {
	Prediction       int     `json:"prediction"`
	AttackProbability float64 `json:"attack_probability"`
	Error            string  `json:"error"`
}

// protectionMiddleware is the core logic. It wraps a "real" handler.
func protectionMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {

		// Read the body, which we need for both prediction and for the real handler
		bodyBytes, err := io.ReadAll(r.Body)
		if err != nil {
			log.Printf("Error reading body: %v", err)
			http.Error(w, "Cannot read request body", http.StatusBadRequest)
			return
		}
		// Restore the body so the next handler can read it
		r.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))

		// 1. Decode the request for our own use
		var reqData IncomingRequest
		if err := json.Unmarshal(bodyBytes, &reqData); err != nil {
			log.Printf("Error decoding JSON: %v", err)
			http.Error(w, "Invalid JSON format", http.StatusBadRequest)
			return
		}

		// 2. Call the Python service for a prediction
		//    We re-use the original bodyBytes, as the Python service
		//    expects the same JSON structure.
		pyReqBody := bytes.NewBuffer(bodyBytes)
		resp, err := httpClient.Post(pythonServiceURL, "application/json", pyReqBody)
		if err != nil {
			log.Printf("FATAL: Python service call failed: %v", err)
			http.Error(w, "Prediction service unavailable", http.StatusServiceUnavailable)
			return
		}
		defer resp.Body.Close()

		// 3. Decode the prediction response
		var pred PredictionResponse
		if err := json.NewDecoder(resp.Body).Decode(&pred); err != nil {
			log.Printf("Error decoding Python response: %v", err)
			http.Error(w, "Prediction service gave bad response", http.StatusInternalServerError)
			return
		}

		// 4. Handle prediction service error
		if resp.StatusCode != http.StatusOK || pred.Error != "" {
			log.Printf("Prediction error: %s", pred.Error)
			http.Error(w, "Prediction failed", http.StatusInternalServerError)
			return
		}

		// 5. The Decision
		if pred.Prediction == 1 { // 1 == Attack
			log.Printf("REJECTED: Attack detected. Probability: %.2f", pred.AttackProbability)
			http.Error(w, "Forbidden: Unsafe request detected", http.StatusForbidden)
			return // Stop processing
		}

		// 6. If 0 (Benign), forward to the real handler
		log.Printf("ACCEPTED: Request benign. Probability: %.2f", pred.AttackProbability)
		// We must create a *new* NopCloser because the original r.Body was
		// already restored once and consumed by the JSON decoder.
		r.Body = io.NopCloser(bytes.NewBuffer(bodyBytes))
		next.ServeHTTP(w, r)
	})
}

// realDataHandler is your *actual* application logic
func realDataHandler(w http.ResponseWriter, r *http.Request) {
	// This handler is only reached if the request is "safe"
	// You can now read the body and process it
	// (Example: just echo it back)

	var reqData IncomingRequest
	if err := json.NewDecoder(r.Body).Decode(&reqData); err != nil {
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	json.NewEncoder(w).Encode(map[string]string{
		"status":  "success",
		"message": "Your safe request was processed.",
		"service": reqData.Service,
	})
}

func main() {
	// This is your "real" route, now wrapped by the middleware
	safeHandler := http.HandlerFunc(realDataHandler)
	http.Handle("/your-data-route", protectionMiddleware(safeHandler))

	log.Println("Starting Go backend on port 8080...")
	log.Println("Endpoint /your-data-route is protected by the ML model.")
	if err := http.ListenAndServe(":8080", nil); err != nil {
		log.Fatalf("Could not start server: %s\n", err)
	}
}