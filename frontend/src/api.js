import axios from "axios";

// All requests target the local FastAPI backend.
const API_BASE = "http://localhost:8000";

const client = axios.create({
  baseURL: API_BASE,
  timeout: 15000,
  headers: { "Content-Type": "application/json" },
});

// --- Action endpoints ------------------------------------------------------

export const triggerCodeRed = () => client.post("/api/action/code-red");

export const analyzeIp = (ip) => client.post("/api/action/analyze-ip", { ip });

export const analyzeFile = (path) =>
  client.post("/api/action/analyze-file", { path });

export const analyzeEmail = (path) =>
  client.post("/api/action/analyze-email", { path });

// Upload an .eml file via the browser file picker (multipart). We use a bare
// axios call so the browser sets the multipart boundary instead of our default
// application/json content type.
export const analyzeEmailUpload = (file) => {
  const form = new FormData();
  form.append("file", file);
  return axios.post(`${API_BASE}/api/action/analyze-email-upload`, form);
};

// Analyze pasted raw email source (e.g. Gmail "Show original").
export const analyzeEmailRaw = (raw, name = "pasted-email") =>
  client.post("/api/action/analyze-email-raw", { raw, name });

// --- Status + logs ---------------------------------------------------------

export const getStatus = () => client.get("/api/status");

export const getLogs = (limit = 100) =>
  client.get("/api/logs", { params: { limit } });

// --- Settings --------------------------------------------------------------

export const setVoice = (enabled) =>
  client.post("/api/settings/voice", { enabled });

export default client;
