import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpExchange;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

/**
 * Backend for JOB HUNTER: POST /analyze with body skills=... (form-urlencoded).
 * JSON response: { "jobs": ["..."], "gaps": [ { "name": "...", "val": 0-100 } ] }
 */
public class JobHunterServer {

    /** Default matches frontend fetch URL; override with -Djobhunter.port=8090 or JOB_HUNTER_PORT. */
    private static int resolvePort() {
        String prop = System.getProperty("jobhunter.port");
        if (prop != null && !prop.isBlank()) {
            return Integer.parseInt(prop.trim());
        }
        String env = System.getenv("JOB_HUNTER_PORT");
        if (env != null && !env.isBlank()) {
            return Integer.parseInt(env.trim());
        }
        return 8080;
    }

    /** Job title -> skill keywords (lowercase) that matter for the role */
    private static final List<JobProfile> JOB_PROFILES = List.of(
            new JobProfile("Frontend Developer",
                    "html", "css", "javascript", "react", "typescript", "vue", "angular", "ui", "sass"),
            new JobProfile("Backend Developer",
                    "java", "python", "node", "nodejs", "api", "sql", "spring", "django", "rest", "microservices"),
            new JobProfile("Data Analyst",
                    "python", "sql", "excel", "statistics", "pandas", "tableau", "power bi", "r ", "analytics"),
            new JobProfile("DevOps Engineer",
                    "docker", "kubernetes", "aws", "ci", "cd", "linux", "terraform", "jenkins", "azure"),
            new JobProfile("Mobile Developer",
                    "swift", "kotlin", "flutter", "react native", "android", "ios", "dart"),
            new JobProfile("Full Stack Developer",
                    "javascript", "react", "node", "nodejs", "sql", "html", "css", "api", "mongodb"),
            new JobProfile("Machine Learning Engineer",
                    "python", "tensorflow", "pytorch", "ml", "deep learning", "numpy", "pandas", "nlp"),
            new JobProfile("QA / Test Engineer",
                    "testing", "selenium", "cypress", "jest", "qa", "automation", "java", "python"),
            new JobProfile("Cloud Engineer",
                    "aws", "azure", "gcp", "cloud", "terraform", "kubernetes", "networking"),
            new JobProfile("Software Engineer",
                    "java", "python", "javascript", "c++", "go", "git", "algorithms", "dsa", "oop")
    );

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final long TRIAL_MS = 14L * 24 * 60 * 60 * 1000;

    private static final ConcurrentHashMap<String, UserData> USERS = new ConcurrentHashMap<>();
    private static final ConcurrentHashMap<String, SessionData> SESSIONS = new ConcurrentHashMap<>();
    private static final List<JobApplication> APPLICATIONS = Collections.synchronizedList(new ArrayList<>());
    private static final Path USERS_FILE = Path.of("users.db");
    private static final Path APPS_FILE = Path.of("applications.db");

    private static final List<ContactRow> CONTACTS = List.of(
            new ContactRow("ethan-tobi", "Ethan & Tobi", "Previously @ Tech"),
            new ContactRow("nikki", "Nikki", "Hiring Manager @ DesignCo"),
            new ContactRow("alex", "Alex", "Engineering Lead @ CloudNine")
    );

    public static void main(String[] args) throws IOException {
        loadData();
        int port = resolvePort();
        HttpServer server = HttpServer.create(new InetSocketAddress(port), 0);

        server.createContext("/analyze", JobHunterServer::handleAnalyze);
        server.createContext("/health", JobHunterServer::handleHealth);
        server.createContext("/api", JobHunterServer::handleApi);
        server.createContext("/", JobHunterServer::handleRoot);

        server.setExecutor(null);
        server.start();
        System.out.println("Job Hunter API: http://localhost:" + port);
        System.out.println("  GET  /            (serves index.html if present)");
        System.out.println("  POST /analyze  (form: skills=...) ");
        System.out.println("  GET  /health");
        System.out.println("  /api/*   auth, contacts, trial (JSON + Bearer token)");
        if (port != 8080) {
            System.out.println("Note: frontend uses port 8080 unless you change index.html fetch URL.");
        }
    }

    /* ===================== REST API (/api) ===================== */

    private static void addCorsApi(HttpExchange ex) {
        ex.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        ex.getResponseHeaders().set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        ex.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    }

    private static void handleApi(HttpExchange ex) throws IOException {
        addCorsApi(ex);
        if ("OPTIONS".equals(ex.getRequestMethod())) {
            ex.sendResponseHeaders(204, -1);
            ex.close();
            return;
        }
        String path = normalizeApiPath(ex.getRequestURI().getPath());
        String method = ex.getRequestMethod();
        try {
            routeApi(ex, method, path);
        } catch (Exception e) {
            e.printStackTrace();
            jsonError(ex, 500, "Server error");
        }
    }

    private static String normalizeApiPath(String path) {
        if (path == null) {
            return "";
        }
        if (path.length() > 1 && path.endsWith("/")) {
            return path.substring(0, path.length() - 1);
        }
        return path;
    }

    private static void routeApi(HttpExchange ex, String method, String path) throws IOException {
        switch (path) {
            case "/api/contacts" -> {
                if ("GET".equals(method)) {
                    handleContactsGet(ex);
                } else {
                    jsonError(ex, 405, "Method not allowed");
                }
            }
            case "/api/contacts/connect" -> {
                if ("POST".equals(method)) {
                    handleContactConnect(ex);
                } else {
                    jsonError(ex, 405, "Method not allowed");
                }
            }
            case "/api/auth/anonymous" -> {
                if ("POST".equals(method)) {
                    handleAuthAnonymous(ex);
                } else {
                    jsonError(ex, 405, "Method not allowed");
                }
            }
            case "/api/auth/me" -> {
                if ("GET".equals(method)) {
                    handleAuthMe(ex);
                } else {
                    jsonError(ex, 405, "Method not allowed");
                }
            }
            case "/api/auth/signup" -> {
                if ("POST".equals(method)) {
                    handleAuthSignup(ex);
                } else {
                    jsonError(ex, 405, "Method not allowed");
                }
            }
            case "/api/auth/login" -> {
                if ("POST".equals(method)) {
                    handleAuthLogin(ex);
                } else {
                    jsonError(ex, 405, "Method not allowed");
                }
            }
            case "/api/auth/logout" -> {
                if ("POST".equals(method)) {
                    handleAuthLogout(ex);
                } else {
                    jsonError(ex, 405, "Method not allowed");
                }
            }
            case "/api/trial/start" -> {
                if ("POST".equals(method)) {
                    handleTrialStart(ex);
                } else {
                    jsonError(ex, 405, "Method not allowed");
                }
            }
            case "/api/recommend" -> {
                if ("POST".equals(method)) {
                    handleRecommend(ex);
                } else {
                    jsonError(ex, 405, "Method not allowed");
                }
            }
            case "/api/ats/jobs" -> {
                if ("GET".equals(method)) {
                    handleAtsJobs(ex);
                } else {
                    jsonError(ex, 405, "Method not allowed");
                }
            }
            case "/api/ats/apply" -> {
                if ("POST".equals(method)) {
                    handleAtsApply(ex);
                } else {
                    jsonError(ex, 405, "Method not allowed");
                }
            }
            case "/api/ats/applications" -> {
                if ("GET".equals(method)) {
                    handleAtsApplications(ex);
                } else {
                    jsonError(ex, 405, "Method not allowed");
                }
            }
            default -> jsonError(ex, 404, "Not found");
        }
    }

    private static void sendJson(HttpExchange ex, int status, String json) throws IOException {
        byte[] b = json.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        ex.sendResponseHeaders(status, b.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(b);
        }
    }

    private static void jsonError(HttpExchange ex, int code, String message) throws IOException {
        addCorsApi(ex);
        String json = "{\"error\":\"" + escapeJson(message) + "\"}";
        sendJson(ex, code, json);
    }

    private static String parseBearer(HttpExchange ex) {
        List<String> auth = ex.getRequestHeaders().get("Authorization");
        if (auth == null || auth.isEmpty()) {
            return null;
        }
        String h = auth.get(0);
        if (h == null) {
            return null;
        }
        h = h.trim();
        if (h.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return h.substring(7).trim();
        }
        return null;
    }

    private static SessionData getSession(HttpExchange ex) {
        String t = parseBearer(ex);
        if (t == null || t.isBlank()) {
            return null;
        }
        return SESSIONS.get(t);
    }

    private static SessionData requireSession(HttpExchange ex) throws IOException {
        SessionData s = getSession(ex);
        if (s == null) {
            jsonError(ex, 401, "Missing or invalid session. Reload the page.");
            return null;
        }
        return s;
    }

    private static String newToken() {
        return UUID.randomUUID().toString().replace("-", "");
    }

    private static void handleContactsGet(HttpExchange ex) throws IOException {
        SessionData s = getSession(ex);
        StringBuilder sb = new StringBuilder();
        sb.append("{\"contacts\":[");
        for (int i = 0; i < CONTACTS.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            ContactRow c = CONTACTS.get(i);
            boolean connected = s != null && s.connectedContactIds.contains(c.id());
            sb.append("{\"id\":\"").append(escapeJson(c.id())).append("\",");
            sb.append("\"name\":\"").append(escapeJson(c.name())).append("\",");
            sb.append("\"subtitle\":\"").append(escapeJson(c.subtitle())).append("\",");
            sb.append("\"connected\":").append(connected).append("}");
        }
        sb.append("],\"count\":").append(CONTACTS.size()).append("}");
        sendJson(ex, 200, sb.toString());
    }

    private static void handleContactConnect(HttpExchange ex) throws IOException {
        SessionData s = requireSession(ex);
        if (s == null) {
            return;
        }
        String body = readBody(ex);
        String cid = extractJsonString(body, "contactId");
        if (cid == null || cid.isBlank()) {
            jsonError(ex, 400, "contactId required");
            return;
        }
        ContactRow found = null;
        for (ContactRow c : CONTACTS) {
            if (c.id().equals(cid)) {
                found = c;
                break;
            }
        }
        if (found == null) {
            jsonError(ex, 404, "Unknown contact");
            return;
        }
        s.connectedContactIds.add(cid);
        String msg = "Connection request sent to " + found.name();
        sendJson(ex, 200, "{\"ok\":true,\"message\":\"" + escapeJson(msg) + "\"}");
    }

    private static void handleAuthAnonymous(HttpExchange ex) throws IOException {
        SessionData s = new SessionData(newToken());
        SESSIONS.put(s.token, s);
        sendJson(ex, 200, "{\"token\":\"" + escapeJson(s.token) + "\",\"guest\":true}");
    }

    private static void handleAuthMe(HttpExchange ex) throws IOException {
        SessionData s = getSession(ex);
        if (s == null) {
            sendJson(ex, 401, "{\"error\":\"Invalid session\",\"guest\":true}");
            return;
        }
        sendJson(ex, 200, buildMeJson(s));
    }

    private static String buildMeJson(SessionData s) {
        boolean guest = s.userEmail == null;
        StringBuilder sb = new StringBuilder();
        sb.append("{\"guest\":").append(guest);
        if (s.userEmail == null) {
            sb.append(",\"email\":null,\"name\":null");
        } else {
            sb.append(",\"email\":\"").append(escapeJson(s.userEmail)).append("\"");
            sb.append(",\"name\":\"").append(escapeJson(s.displayName == null ? "" : s.displayName)).append("\"");
        }
        sb.append(",\"trialActive\":").append(s.trialActive());
        sb.append(",\"trialEndsAt\":").append(s.trialEndsMs);
        sb.append(",\"connections\":[");
        boolean first = true;
        for (String id : s.connectedContactIds) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            sb.append('"').append(escapeJson(id)).append('"');
        }
        sb.append("]}");
        return sb.toString();
    }

    private static void handleAuthSignup(HttpExchange ex) throws IOException {
        String body = readBody(ex);
        String name = extractJsonString(body, "name");
        String email = extractJsonString(body, "email");
        String password = extractJsonString(body, "password");
        if (email == null || email.isBlank() || password == null || password.length() < 6) {
            jsonError(ex, 400, "Valid email and password (6+ characters) required");
            return;
        }
        String em = email.trim().toLowerCase(Locale.ROOT);
        if (USERS.containsKey(em)) {
            jsonError(ex, 409, "Email already registered");
            return;
        }
        try {
            String display = name == null ? "" : name.trim();
            UserData u = createUser(em, display, password);
            USERS.put(em, u);
            saveUsers();
            String old = parseBearer(ex);
            if (old != null) {
                SESSIONS.remove(old);
            }
            SessionData s = newSessionForUser(u);
            SESSIONS.put(s.token, s);
            sendJson(ex, 201, authPayload(s, u));
        } catch (Exception e) {
            e.printStackTrace();
            jsonError(ex, 500, "Could not create account");
        }
    }

    private static void handleAuthLogin(HttpExchange ex) throws IOException {
        String body = readBody(ex);
        String email = extractJsonString(body, "email");
        String password = extractJsonString(body, "password");
        if (email == null || email.isBlank() || password == null) {
            jsonError(ex, 400, "Email and password required");
            return;
        }
        UserData u = USERS.get(email.trim().toLowerCase(Locale.ROOT));
        if (u == null || !verifyPassword(u, password)) {
            jsonError(ex, 401, "Invalid email or password");
            return;
        }
        String old = parseBearer(ex);
        if (old != null) {
            SESSIONS.remove(old);
        }
        SessionData s = newSessionForUser(u);
        SESSIONS.put(s.token, s);
        sendJson(ex, 200, authPayload(s, u));
    }

    private static void handleAuthLogout(HttpExchange ex) throws IOException {
        String t = parseBearer(ex);
        if (t != null) {
            SESSIONS.remove(t);
        }
        sendJson(ex, 200, "{\"ok\":true}");
    }

    private static void handleTrialStart(HttpExchange ex) throws IOException {
        SessionData s = requireSession(ex);
        if (s == null) {
            return;
        }
        s.trialEndsMs = System.currentTimeMillis() + TRIAL_MS;
        sendJson(ex, 200, "{\"ok\":true,\"trialActive\":true,\"trialEndsAt\":" + s.trialEndsMs + "}");
    }

    private static void handleAtsJobs(HttpExchange ex) throws IOException {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"jobs\":[");
        for (int i = 0; i < JOB_PROFILES.size(); i++) {
            if (i > 0) sb.append(",");
            JobProfile p = JOB_PROFILES.get(i);
            sb.append("{\"title\":\"").append(escapeJson(p.title())).append("\",");
            sb.append("\"skills\":[");
            for (int j = 0; j < p.skills().length; j++) {
                if (j > 0) sb.append(",");
                sb.append("\"").append(escapeJson(p.skills()[j])).append("\"");
            }
            sb.append("]}");
        }
        sb.append("]}");
        sendJson(ex, 200, sb.toString());
    }

    private static void handleAtsApply(HttpExchange ex) throws IOException {
        SessionData s = requireSession(ex);
        if (s == null || s.userEmail == null) {
            jsonError(ex, 401, "Login required to apply");
            return;
        }
        String body = readBody(ex);
        String jobTitle = extractJsonString(body, "jobTitle");
        if (jobTitle == null || jobTitle.isBlank()) {
            jsonError(ex, 400, "jobTitle required");
            return;
        }
        JobApplication app = new JobApplication(newToken(), s.userEmail, jobTitle, "Pending", System.currentTimeMillis());
        APPLICATIONS.add(app);
        saveApplications();
        sendJson(ex, 201, "{\"ok\":true,\"applicationId\":\"" + app.id() + "\"}");
    }

    private static void handleAtsApplications(HttpExchange ex) throws IOException {
        SessionData s = requireSession(ex);
        if (s == null || s.userEmail == null) {
            jsonError(ex, 401, "Login required");
            return;
        }
        List<JobApplication> userApps = APPLICATIONS.stream()
                .filter(a -> a.userEmail().equals(s.userEmail))
                .collect(Collectors.toList());

        StringBuilder sb = new StringBuilder();
        sb.append("{\"applications\":[");
        for (int i = 0; i < userApps.size(); i++) {
            if (i > 0) sb.append(",");
            JobApplication a = userApps.get(i);
            sb.append("{\"id\":\"").append(escapeJson(a.id())).append("\",");
            sb.append("\"jobTitle\":\"").append(escapeJson(a.jobTitle())).append("\",");
            sb.append("\"status\":\"").append(escapeJson(a.status())).append("\",");
            sb.append("\"appliedAt\":").append(a.appliedAt()).append("}");
        }
        sb.append("]}");
        sendJson(ex, 200, sb.toString());
    }

    private static void handleRecommend(HttpExchange ex) throws IOException {
        SessionData s = requireSession(ex);
        if (s == null) {
            return;
        }

        String ct = ex.getRequestHeaders().getFirst("Content-Type");
        if (ct == null || !ct.toLowerCase(Locale.ROOT).contains("multipart/form-data")) {
            jsonError(ex, 400, "Use multipart/form-data with skills and resume");
            return;
        }

        String boundary = extractBoundary(ct);
        if (boundary == null || boundary.isBlank()) {
            jsonError(ex, 400, "Invalid multipart boundary");
            return;
        }

        byte[] bodyBytes;
        try (InputStream is = ex.getRequestBody()) {
            bodyBytes = is.readAllBytes();
        }
        Map<String, MultipartPart> parts = parseMultipart(bodyBytes, boundary);

        String skillsInput = "";
        MultipartPart sk = parts.get("skills");
        if (sk != null) {
            skillsInput = sk.value == null ? "" : sk.value;
        }

        MultipartPart resume = parts.get("resume");
        String resumeText = "";
        String resumeName = "";
        if (resume != null) {
            resumeName = resume.fileName == null ? "" : resume.fileName;
            resumeText = resume.value == null ? "" : resume.value;
        }

        Set<String> userTokens = new LinkedHashSet<>();
        userTokens.addAll(tokenizeSkills(skillsInput));
        userTokens.addAll(tokenizeSkills(extractResumeSkills(resumeText)));

        List<ScoredJob> scored = scoreJobs(userTokens);
        scored.sort(Comparator.comparingInt((ScoredJob sj) -> sj.score).reversed());
        List<String> jobsOut = new ArrayList<>();
        for (ScoredJob sj : scored) {
            if (jobsOut.size() >= 5) {
                break;
            }
            if (sj.score > 0 || userTokens.isEmpty()) {
                jobsOut.add(sj.profile.title());
            }
        }
        if (jobsOut.isEmpty()) {
            jobsOut.add("Software Engineer");
        }

        List<String> companies = recommendCompanies(jobsOut, userTokens);
        JobProfile top = scored.isEmpty() ? JOB_PROFILES.get(JOB_PROFILES.size() - 1) : scored.get(0).profile();
        List<GapSkill> gaps = buildGaps(userTokens, top);

        StringBuilder sb = new StringBuilder();
        sb.append("{\"ok\":true");
        sb.append(",\"resumeFile\":\"").append(escapeJson(resumeName)).append("\"");
        sb.append(",\"jobs\":[");
        for (int i = 0; i < jobsOut.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append("\"").append(escapeJson(jobsOut.get(i))).append("\"");
        }
        sb.append("],\"companies\":[");
        for (int i = 0; i < companies.size(); i++) {
            if (i > 0) sb.append(",");
            sb.append("\"").append(escapeJson(companies.get(i))).append("\"");
        }
        sb.append("],\"gaps\":[");
        for (int i = 0; i < gaps.size(); i++) {
            if (i > 0) sb.append(",");
            GapSkill g = gaps.get(i);
            sb.append("{\"name\":\"").append(escapeJson(g.name())).append("\",\"val\":").append(g.val()).append("}");
        }
        sb.append("]}");
        sendJson(ex, 200, sb.toString());
    }

    private static String authPayload(SessionData s, UserData u) {
        return "{\"token\":\"" + escapeJson(s.token) + "\",\"user\":" + userJson(u, s) + "}";
    }

    private static String userJson(UserData u, SessionData s) {
        String nm = s.displayName != null && !s.displayName.isBlank() ? s.displayName : u.name();
        if (nm == null || nm.isBlank()) {
            int at = u.email().indexOf('@');
            nm = at > 0 ? u.email().substring(0, at) : u.email();
        }
        return "{\"email\":\"" + escapeJson(u.email()) + "\",\"name\":\"" + escapeJson(nm) + "\","
                + "\"trialActive\":" + s.trialActive() + ",\"trialEndsAt\":" + s.trialEndsMs + "}";
    }

    private static SessionData newSessionForUser(UserData u) {
        SessionData s = new SessionData(newToken());
        s.userEmail = u.email();
        String nm = u.name();
        if (nm == null || nm.isBlank()) {
            int at = u.email().indexOf('@');
            nm = at > 0 ? u.email().substring(0, at) : u.email();
        }
        s.displayName = nm;
        return s;
    }

    private static UserData createUser(String email, String name, String password) throws Exception {
        byte[] salt = new byte[16];
        SECURE_RANDOM.nextBytes(salt);
        String saltHex = toHex(salt);
        String hashHex = toHex(hashWithSalt(salt, password));
        return new UserData(email, name == null ? "" : name, saltHex, hashHex);
    }

    private static boolean verifyPassword(UserData u, String password) {
        try {
            byte[] salt = fromHex(u.saltHex());
            byte[] h = hashWithSalt(salt, password);
            return toHex(h).equals(u.hashHex());
        } catch (Exception e) {
            return false;
        }
    }

    private static byte[] hashWithSalt(byte[] salt, String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        md.update(salt);
        md.update(password.getBytes(StandardCharsets.UTF_8));
        return md.digest();
    }

    private static String toHex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) {
            sb.append(String.format(Locale.ROOT, "%02x", x));
        }
        return sb.toString();
    }

    private static byte[] fromHex(String s) {
        int n = s.length() / 2;
        byte[] out = new byte[n];
        for (int i = 0; i < n; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static String extractJsonString(String body, String key) {
        if (body == null) {
            return null;
        }
        String needle = "\"" + key + "\"";
        int k = body.indexOf(needle);
        if (k < 0) {
            return null;
        }
        int colon = body.indexOf(':', k + needle.length());
        if (colon < 0) {
            return null;
        }
        int i = colon + 1;
        while (i < body.length() && Character.isWhitespace(body.charAt(i))) {
            i++;
        }
        if (i >= body.length() || body.charAt(i) != '"') {
            return null;
        }
        i++;
        StringBuilder sb = new StringBuilder();
        while (i < body.length()) {
            char c = body.charAt(i);
            if (c == '\\' && i + 1 < body.length()) {
                char n = body.charAt(i + 1);
                switch (n) {
                    case '"', '\\', '/' -> sb.append(n);
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    default -> sb.append(n);
                }
                i += 2;
                continue;
            }
            if (c == '"') {
                break;
            }
            sb.append(c);
            i++;
        }
        return sb.toString();
    }

    private static final class SessionData {
        final String token;
        volatile String userEmail;
        volatile String displayName;
        volatile long trialEndsMs;
        final Set<String> connectedContactIds = ConcurrentHashMap.newKeySet();

        SessionData(String token) {
            this.token = token;
        }

        boolean trialActive() {
            return trialEndsMs > System.currentTimeMillis();
        }
    }

    private record UserData(String email, String name, String saltHex, String hashHex) {}
    private record ContactRow(String id, String name, String subtitle) {}
    private record JobApplication(String id, String userEmail, String jobTitle, String status, long appliedAt) {}

    private static void loadData() {
        try {
            if (Files.exists(USERS_FILE)) {
                List<String> lines = Files.readAllLines(USERS_FILE);
                for (String line : lines) {
                    String[] p = line.split("\\|");
                    if (p.length == 4) {
                        USERS.put(p[0], new UserData(p[0], p[1], p[2], p[3]));
                    }
                }
            }
            if (Files.exists(APPS_FILE)) {
                List<String> lines = Files.readAllLines(APPS_FILE);
                for (String line : lines) {
                    String[] p = line.split("\\|");
                    if (p.length == 5) {
                        APPLICATIONS.add(new JobApplication(p[0], p[1], p[2], p[3], Long.parseLong(p[4])));
                    }
                }
            }
        } catch (Exception e) {
            System.err.println("Error loading data: " + e.getMessage());
        }
    }

    private static synchronized void saveUsers() {
        try {
            List<String> lines = USERS.values().stream()
                    .map(u -> u.email() + "|" + u.name() + "|" + u.saltHex() + "|" + u.hashHex())
                    .collect(Collectors.toList());
            Files.write(USERS_FILE, lines);
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    private static synchronized void saveApplications() {
        try {
            List<String> lines = APPLICATIONS.stream()
                    .map(a -> a.id() + "|" + a.userEmail() + "|" + a.jobTitle() + "|" + a.status() + "|" + a.appliedAt())
                    .collect(Collectors.toList());
            Files.write(APPS_FILE, lines);
        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    /**
     * Serves the SPA so opening http://localhost:8080/ works in the browser.
     * More specific paths (/analyze, /health) are handled by their own contexts.
     */
    private static void handleRoot(HttpExchange exchange) throws IOException {
        addCors(exchange);
        if ("OPTIONS".equals(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
            return;
        }
        if (!"GET".equals(exchange.getRequestMethod())) {
            sendMethodNotAllowed(exchange);
            return;
        }
        String path = exchange.getRequestURI().getPath();
        if (path == null) {
            path = "/";
        }
        if (!"/".equals(path) && !"/index.html".equals(path)) {
            byte[] nf = "Not Found".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(404, nf.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(nf);
            }
            return;
        }
        byte[] html = loadIndexHtml();
        if (html == null) {
            String fallback = "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>Job Hunter</title></head>"
                    + "<body style=\"font-family:system-ui;padding:2rem;\">"
                    + "<h1>Job Hunter API</h1>"
                    + "<p>Open <code>WEB_INF/index.html</code> from disk, or place <code>index.html</code> next to the server and reload.</p>"
                    + "<ul><li><a href=\"/health\">GET /health</a></li>"
                    + "<li>POST /analyze with form field <code>skills</code></li></ul>"
                    + "</body></html>";
            html = fallback.getBytes(StandardCharsets.UTF_8);
        }
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        exchange.sendResponseHeaders(200, html.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(html);
        }
    }

    private static byte[] loadIndexHtml() {
        List<Path> candidates = new ArrayList<>();
        candidates.add(Path.of("index.html"));
        String ud = System.getProperty("user.dir");
        if (ud != null && !ud.isBlank()) {
            candidates.add(Path.of(ud, "index.html"));
        }
        try {
            var cs = JobHunterServer.class.getProtectionDomain().getCodeSource();
            if (cs != null && cs.getLocation() != null) {
                Path base = Path.of(cs.getLocation().toURI());
                if (Files.isRegularFile(base)) {
                    base = base.getParent();
                }
                candidates.add(base.resolve("index.html"));
            }
        } catch (Exception ignored) {
            // optional classpath resolution
        }
        for (Path p : candidates) {
            try {
                if (Files.isRegularFile(p)) {
                    return Files.readAllBytes(p);
                }
            } catch (IOException ignored) {
                // try next
            }
        }
        return null;
    }

    private static void handleHealth(HttpExchange exchange) throws IOException {
        addCors(exchange);
        if ("OPTIONS".equals(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
            return;
        }
        if (!"GET".equals(exchange.getRequestMethod())) {
            sendMethodNotAllowed(exchange);
            return;
        }
        byte[] body = "{\"status\":\"ok\"}".getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.sendResponseHeaders(200, body.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(body);
        }
    }

    private static void handleAnalyze(HttpExchange exchange) throws IOException {
        addCors(exchange);

        if ("OPTIONS".equals(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
            return;
        }

        if (!"POST".equals(exchange.getRequestMethod())) {
            sendMethodNotAllowed(exchange);
            return;
        }

        String rawBody = readBody(exchange);
        String skillsParam = parseFormField(rawBody, "skills");
        Set<String> userTokens = tokenizeSkills(skillsParam);

        List<ScoredJob> scored = scoreJobs(userTokens);
        scored.sort(Comparator.comparingInt((ScoredJob s) -> s.score).reversed());

        List<String> jobsOut = new ArrayList<>();
        int maxJobs = 6;
        for (ScoredJob sj : scored) {
            if (jobsOut.size() >= maxJobs) break;
            if (sj.score > 0 || userTokens.isEmpty()) {
                if (!jobsOut.contains(sj.profile.title)) {
                    jobsOut.add(sj.profile.title);
                }
            }
        }
        if (jobsOut.isEmpty()) {
            jobsOut.add("Software Engineer");
        }

        JobProfile top = scored.isEmpty() ? JOB_PROFILES.get(JOB_PROFILES.size() - 1) : scored.get(0).profile;
        List<GapSkill> gaps = buildGaps(userTokens, top);

        String json = toJson(jobsOut, gaps);
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);

        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(bytes);
        }
    }

    private static void addCors(HttpExchange exchange) {
        exchange.getResponseHeaders().set("Access-Control-Allow-Origin", "*");
        exchange.getResponseHeaders().set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
        exchange.getResponseHeaders().set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    }

    private static void sendMethodNotAllowed(HttpExchange exchange) throws IOException {
        byte[] msg = "Method Not Allowed".getBytes(StandardCharsets.UTF_8);
        exchange.sendResponseHeaders(405, msg.length);
        try (OutputStream os = exchange.getResponseBody()) {
            os.write(msg);
        }
    }

    private static String readBody(HttpExchange exchange) throws IOException {
        try (InputStream is = exchange.getRequestBody()) {
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static String extractBoundary(String contentType) {
        String[] parts = contentType.split(";");
        for (String p : parts) {
            String t = p.trim();
            if (t.startsWith("boundary=")) {
                String b = t.substring("boundary=".length()).trim();
                if (b.startsWith("\"") && b.endsWith("\"") && b.length() >= 2) {
                    return b.substring(1, b.length() - 1);
                }
                return b;
            }
        }
        return null;
    }

    private static Map<String, MultipartPart> parseMultipart(byte[] bodyBytes, String boundary) {
        Map<String, MultipartPart> out = new HashMap<>();
        String body = new String(bodyBytes, StandardCharsets.ISO_8859_1);
        String marker = "--" + boundary;
        String[] chunks = body.split(java.util.regex.Pattern.quote(marker));
        for (String chunk : chunks) {
            if (chunk == null || chunk.isBlank() || chunk.equals("--") || chunk.equals("--\r\n")) {
                continue;
            }
            String normalized = chunk;
            if (normalized.startsWith("\r\n")) normalized = normalized.substring(2);
            if (normalized.endsWith("\r\n")) normalized = normalized.substring(0, normalized.length() - 2);
            if (normalized.endsWith("--")) normalized = normalized.substring(0, normalized.length() - 2);

            int sep = normalized.indexOf("\r\n\r\n");
            if (sep < 0) continue;
            String headers = normalized.substring(0, sep);
            String valueRaw = normalized.substring(sep + 4);

            String name = headerAttr(headers, "name");
            if (name == null || name.isBlank()) continue;
            String filename = headerAttr(headers, "filename");
            String value = new String(valueRaw.getBytes(StandardCharsets.ISO_8859_1), StandardCharsets.UTF_8).trim();
            out.put(name, new MultipartPart(name, filename, value));
        }
        return out;
    }

    private static String headerAttr(String headers, String attr) {
        String token = attr + "=\"";
        int i = headers.indexOf(token);
        if (i < 0) return null;
        int start = i + token.length();
        int end = headers.indexOf("\"", start);
        if (end < 0) return null;
        return headers.substring(start, end);
    }

    private static String extractResumeSkills(String resumeText) {
        if (resumeText == null || resumeText.isBlank()) return "";
        String lower = resumeText.toLowerCase(Locale.ROOT);
        List<String> known = List.of(
                "java", "python", "javascript", "typescript", "react", "node", "spring", "sql", "aws",
                "docker", "kubernetes", "html", "css", "django", "pandas", "tensorflow", "pytorch",
                "go", "c++", "git", "rest", "mongodb", "linux", "azure", "gcp"
        );
        List<String> found = new ArrayList<>();
        for (String k : known) {
            if (lower.contains(k)) {
                found.add(k);
            }
        }
        return String.join(",", found);
    }

    private static List<String> recommendCompanies(List<String> jobs, Set<String> tokens) {
        LinkedHashSet<String> out = new LinkedHashSet<>();
        String j = String.join(" ", jobs).toLowerCase(Locale.ROOT);
        if (j.contains("frontend") || j.contains("full stack") || tokens.contains("react")) {
            out.add("Vercel");
            out.add("Figma");
            out.add("Atlassian");
        }
        if (j.contains("backend") || tokens.contains("java") || tokens.contains("spring")) {
            out.add("Stripe");
            out.add("Datadog");
            out.add("Shopify");
        }
        if (j.contains("data") || j.contains("machine") || tokens.contains("python")) {
            out.add("NVIDIA");
            out.add("Snowflake");
            out.add("Palantir");
        }
        if (j.contains("devops") || tokens.contains("aws") || tokens.contains("docker")) {
            out.add("HashiCorp");
            out.add("Cloudflare");
            out.add("DigitalOcean");
        }
        if (out.isEmpty()) {
            out.add("Google");
            out.add("Microsoft");
            out.add("Amazon");
        }
        return new ArrayList<>(out).subList(0, Math.min(6, out.size()));
    }

    /** application/x-www-form-urlencoded: extract first value for a field name */
    private static String parseFormField(String body, String field) {
        if (body == null || body.isEmpty()) return "";
        for (String part : body.split("&")) {
            int eq = part.indexOf('=');
            if (eq <= 0) continue;
            String key = urlDecode(part.substring(0, eq).trim());
            if (!field.equals(key)) continue;
            return urlDecode(part.substring(eq + 1));
        }
        return "";
    }

    private static String urlDecode(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return s;
        }
    }

    private static Set<String> tokenizeSkills(String skills) {
        if (skills == null || skills.isBlank()) return Collections.emptySet();
        String lower = skills.toLowerCase(Locale.ROOT);
        Set<String> out = new LinkedHashSet<>();
        for (String piece : lower.split("[,;\\n]+")) {
            String t = piece.trim().replaceAll("\\s+", " ");
            if (!t.isEmpty()) out.add(t);
        }
        return out;
    }

    private static List<ScoredJob> scoreJobs(Set<String> userTokens) {
        List<ScoredJob> list = new ArrayList<>();
        for (JobProfile p : JOB_PROFILES) {
            int score = 0;
            for (String req : p.skills) {
                if (matchesUser(userTokens, req)) score += 10;
            }
            list.add(new ScoredJob(p, score));
        }
        return list;
    }

    private static boolean matchesUser(Set<String> userTokens, String requirement) {
        for (String u : userTokens) {
            if (u.contains(requirement) || requirement.contains(u)) return true;
            if (levenshteinOk(u, requirement)) return true;
        }
        return false;
    }

    /** True if strings are very close (typos like "pyton" ~ "python") */
    private static boolean levenshteinOk(String a, String b) {
        if (a.length() < 3 || b.length() < 3) return false;
        int d = levenshtein(a, b);
        int max = Math.max(a.length(), b.length());
        return d <= 1 || (max >= 5 && d <= 2);
    }

    private static int levenshtein(String a, String b) {
        int n = a.length(), m = b.length();
        int[] prev = new int[m + 1];
        int[] cur = new int[m + 1];
        for (int j = 0; j <= m; j++) prev[j] = j;
        for (int i = 1; i <= n; i++) {
            cur[0] = i;
            for (int j = 1; j <= m; j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                cur[j] = Math.min(Math.min(cur[j - 1], prev[j]) + 1, prev[j - 1] + cost);
            }
            int[] tmp = prev;
            prev = cur;
            cur = tmp;
        }
        return prev[m];
    }

    /**
     * Skills user is weak on for the primary role: val = estimated strength 0-100
     * (short bar = bigger gap to close).
     */
    private static List<GapSkill> buildGaps(Set<String> userTokens, JobProfile primary) {
        Map<String, GapSkill> gapByLabel = new LinkedHashMap<>();
        for (String req : primary.skills) {
            int val = strengthForRequirement(userTokens, req);
            if (val < 85) {
                String label = formatSkillLabel(req);
                gapByLabel.merge(label, new GapSkill(label, val),
                        (a, b) -> a.val <= b.val ? a : b);
            }
        }
        List<GapSkill> gaps = new ArrayList<>(gapByLabel.values());
        gaps.sort(Comparator.comparingInt(g -> g.val));
        if (gaps.size() > 8) {
            gaps = new ArrayList<>(gaps.subList(0, 8));
        }
        if (gaps.isEmpty()) {
            gaps.add(new GapSkill("Keep learning", 75));
            gaps.add(new GapSkill("System design", 55));
            gaps.add(new GapSkill("Communication", 65));
        }
        return gaps.stream().limit(6).collect(Collectors.toList());
    }

    private static String formatSkillLabel(String req) {
        String lower = req.toLowerCase(Locale.ROOT);
        return switch (lower) {
            case "go" -> "Go";
            case "sql" -> "SQL";
            case "aws" -> "AWS";
            case "gcp" -> "GCP";
            case "nlp" -> "NLP";
            case "dsa" -> "DSA";
            case "ui" -> "UI";
            case "qa" -> "QA";
            case "ml" -> "ML";
            case "ci" -> "CI/CD";
            case "cd" -> "CI/CD";
            default -> {
                if (req.length() <= 2) yield req.toUpperCase(Locale.ROOT);
                yield Character.toUpperCase(req.charAt(0)) + req.substring(1);
            }
        };
    }

    private static int strengthForRequirement(Set<String> userTokens, String requirement) {
        if (matchesUser(userTokens, requirement)) {
            return 70 + Math.min(30, requirement.length() * 2);
        }
        int best = 0;
        for (String u : userTokens) {
            int overlap = longestCommonSubstringLength(u, requirement);
            if (overlap >= 3) {
                int pct = (int) (100.0 * overlap / Math.max(requirement.length(), u.length()));
                best = Math.max(best, Math.min(55, pct));
            }
        }
        return Math.min(100, best);
    }

    private static int longestCommonSubstringLength(String a, String b) {
        int best = 0;
        for (int i = 0; i < a.length(); i++) {
            for (int j = 0; j < b.length(); j++) {
                int len = 0;
                while (i + len < a.length() && j + len < b.length()
                        && a.charAt(i + len) == b.charAt(j + len)) {
                    len++;
                }
                best = Math.max(best, len);
            }
        }
        return best;
    }

    private static String toJson(List<String> jobs, List<GapSkill> gaps) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"jobs\":");
        sb.append("[");
        for (int i = 0; i < jobs.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append('"').append(escapeJson(jobs.get(i))).append('"');
        }
        sb.append("],\"gaps\":[");
        for (int i = 0; i < gaps.size(); i++) {
            if (i > 0) sb.append(',');
            GapSkill g = gaps.get(i);
            sb.append("{\"name\":\"").append(escapeJson(g.name)).append("\",\"val\":").append(g.val).append("}");
        }
        sb.append("]}");
        return sb.toString();
    }

    private static String escapeJson(String s) {
        if (s == null) return "";
        StringBuilder out = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '\\' -> out.append("\\\\");
                case '"' -> out.append("\\\"");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
                    else out.append(c);
                }
            }
        }
        return out.toString();
    }

    private record JobProfile(String title, String... skills) {}
    private record ScoredJob(JobProfile profile, int score) {}
    private record GapSkill(String name, int val) {}
    private record MultipartPart(String name, String fileName, String value) {}
}
