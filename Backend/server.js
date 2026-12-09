
"use strict";
const ML_API_URL = process.env.ML_API_URL || "http://127.0.0.1:8001";

const express = require("express");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const FRONTEND_PATH = path.join(__dirname, "..", "Frontend");

app.disable("x-powered-by");
app.use(express.json({ limit: "100kb" }));
app.use(express.static(FRONTEND_PATH));


app.get("/api/check-analyzer", (req, res) => {
    const fs = require("fs");

    res.json({
        frontendPath: FRONTEND_PATH,
        analyzerExists: fs.existsSync(
            path.join(FRONTEND_PATH, "analyzer.html")
        )
    });
});

// Dashboard.
app.get("/", (req, res) => {
  res.sendFile(path.join(FRONTEND_PATH, "mp.html"));
});

// Backend health check.
app.get("/api/health", (req, res) => {
  res.json({
    status: "ok",
    service: "Sentry API",
    timestamp: new Date().toISOString()
  });
});

// Suspicious phrases.
const SUSPICIOUS_PHRASES = [
  "verify your account",
  "urgent action required",
  "click here immediately",
  "your account will be suspended",
  "confirm your password",
  "send your password",
  "send us your password",
  "share your password",
  "provide your password",
  "share your otp",
  "send your otp",
  "send us your otp",
  "one-time password",
  "unusual activity detected",
  "account will be closed",
  "permanent account closure",
  "permanent account suspension",
  "update your payment information",
  "avoid immediate suspension",
  "limited time offer",
  "act now",
  "claim your prize",
  "cash prize",
  "processing fee",
  "registration fee",
  "selected to receive",
  "verify your identity",
  "confirm your identity",
  "account access will be blocked",
  "failure to act",
  "suspicious activity",
  "unusual login activity"
];

// Urgency phrases.
const URGENCY_PHRASES = [
  "immediately",
  "urgent",
  "right now",
  "within 24 hours",
  "expires today",
  "final warning",
  "act now",
  "last chance",
  "limited time",
  "without delay",
  "as soon as possible",
  "permanently suspended",
  "immediate action",
  "respond immediately"
];


// Financial phrases.
const FINANCIAL_PHRASES = [
  "wire transfer",
  "bank details",
  "credit card",
  "payment required",
  "gift card",
  "cryptocurrency",
  "send money",
  "refund processing",
  "payment information",
  "bitcoin",
  "processing fee",
  "registration fee",
  "claim your reward",
  "cash prize",
  "transfer money",
  "pay a fee",
  "advance payment",
  "financial information",
  "bank account details"
];


function addFinding(findings, title, points, message) {
  findings.push({ title, points, message });
}

// Original rule-based email analysis.
function analyzeEmail({ sender, subject, message }) {
  const fullText = `${subject}\n${message}`.toLowerCase();
  const findings = [];

  let score = 0;

  // Look for suspicious phrases.
  const matchedPhrases = SUSPICIOUS_PHRASES.filter(phrase =>
    fullText.includes(phrase)
  );

  if (matchedPhrases.length > 0) {
    const points = Math.min(30, matchedPhrases.length * 10);
    score += points;

    addFinding(
      findings,
      "Suspicious wording",
      points,
      `Found suspicious phrase(s): ${matchedPhrases.join(", ")}.`
    );
  }

  // Count URLs.
  const urlMatches = message.match(/https?:\/\/[^\s<>"']+/gi) || [];

  if (urlMatches.length > 0) {
    const points = Math.min(15, urlMatches.length * 5);
    score += points;
    addFinding(
      findings,
      "Links detected",
      0,
      `Found ${urlMatches.length} URL(s). Inspect the destination before opening any link.`
    );
  }

  // Check for raw IP-address URLs.
  const ipUrlPattern =
    /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:[/?#][^\s<>"']*)?/i;

  if (ipUrlPattern.test(message)) {
    score += 25;

    addFinding(
      findings,
      "IP-address link",
      25,
      "A link appears to use an IP address instead of a conventional domain name."
    );
  }

  // Urgent language.
  const urgencyMatches = URGENCY_PHRASES.filter(phrase =>
    fullText.includes(phrase)
  );

  if (urgencyMatches.length > 0) {
    const points = Math.min(15, urgencyMatches.length * 5);
    score += points;

    addFinding(
      findings,
      "Urgent language",
      points,
      `Urgency-related wording detected: ${urgencyMatches.join(", ")}.`
    );
  }

  // Payment-related requests.
  const financialMatches = FINANCIAL_PHRASES.filter(phrase =>
    fullText.includes(phrase)
  );

  if (financialMatches.length > 0) {
    const points = Math.min(15, financialMatches.length * 5);
    score += points;

    addFinding(
      findings,
      "Financial wording",
      points,
      `Financial or payment-related wording detected: ${financialMatches.join(", ")}.`
    );
  }

  // Check for a malformed sender address.
  const senderPattern = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
  if (!senderPattern.test(sender)) {
    score += 10;
    addFinding(
      findings,
      "Unusual sender address",
      10,
      "The sender address does not match the expected email-address format."
    );
  }

  // Check for sender and link domain mismatch.
  const senderDomain = (sender.split("@")[1] || "").toLowerCase();
  const externalDomains = new Set();

  for (const url of urlMatches) {
    try {
      const domain = new URL(url).hostname.toLowerCase();

      if (domain && senderDomain && domain !== senderDomain) {
        externalDomains.add(domain);
      }
    } catch {
      // Ignore URLs that cannot be parsed.
    }
  }

  if (senderDomain && externalDomains.size > 0) {
    score += 10;
    addFinding(
      findings,
      "External link domain",
      0,
      "At least one link uses a domain different from the sender's domain. This can be normal, but verify unexpected links."
    );
  }

  score = Math.max(0, Math.min(100, score));

  let level;

  if (score >= 60) {
    level = "High";
  } else if (score >= 30) {
    level = "Medium";
  } else {
    level = "Low";
  }

  const warnings = findings.map(finding => finding.message);

  if (warnings.length === 0) {
    warnings.push("No configured suspicious patterns were detected.");
  }

  const advice = [];

  if (level === "High") {
    advice.push("Do not click links, open unexpected attachments, or provide passwords or payment details.");
    advice.push("Verify the message through the organization's official website or a known contact method.");
  } else if (level === "Medium") {
    advice.push("Inspect links carefully and independently verify unexpected requests.");
    advice.push("Do not share passwords, one-time codes, or financial information in response to the message.");
  } else {
    advice.push("No strong configured warning patterns were found, but the email is not guaranteed to be safe.");
    advice.push("Check the sender address and destination of any links before taking action.");
  }

  return {
    score,
    level,
    warnings,
    advice,
    notice: "Sentry uses configurable pattern-based checks. This score is an estimate, not proof of fraud or safety."
  };
}

// Python ML API integration with a 10-second timeout.
async function analyzeWithML(subject, message) {
  try {
    const controller = new AbortController();

    const timeout = setTimeout(() => {
      controller.abort();
    }, 10000);

    try {
    const response = await fetch(`${ML_API_URL}/predict`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json"
        },
        body: JSON.stringify({ subject, message }),
        signal: controller.signal
      });

      if (!response.ok) {
        throw new Error("Python ML API returned an error.");
      }

      return await response.json();

    } finally {
      clearTimeout(timeout);
    }

  } catch (error) {
    console.error("ML API connection error:", error.message);

    return {
      prediction: null,
      classification: "Unavailable",
      notice: "ML service is currently unavailable."
    };
  }
}

// Main email analysis endpoint.
app.post("/api/analyze", async (req, res) => {
  const { sender, subject, message } = req.body || {};

  if (
    typeof sender !== "string" ||
    typeof subject !== "string" ||
    typeof message !== "string"
  ) {
    return res.status(400).json({
      error: "Sender, subject, and message must all be strings."
    });
  }

  const cleanSender = sender.trim();
  const cleanSubject = subject.trim();
  const cleanMessage = message.trim();

  if (!cleanSender || !cleanSubject || !cleanMessage) {
    return res.status(400).json({
      error: "Please provide a sender, subject, and message."
    });
  }

  if (cleanSender.length > 254) {
    return res.status(400).json({
      error: "Sender address is too long."
    });
  }

  const senderPattern =
    /^[^\s@]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$/;

  if (!senderPattern.test(cleanSender)) {
    return res.status(400).json({
      error: "Please enter a valid sender email address."
    });
  }

  if (cleanSubject.length > 500) {
    return res.status(400).json({
      error: "Subject is too long."
    });
  }

  if (cleanMessage.length > 50000) {
    return res.status(400).json({
      error: "Email message is too long."
    });
  }

  try {
    const result = analyzeEmail({
      sender: cleanSender,
      subject: cleanSubject,
      message: cleanMessage
    });

    const mlResult = await analyzeWithML(
      cleanSubject,
      cleanMessage
    );

    return res.json({
      ...result,
      mlAnalysis: mlResult
    });

  } catch (error) {
    console.error("Email analysis error:", error);

    return res.status(500).json({
      error: "An unexpected error occurred during email analysis."
    });
  }
});

// Check required frontend files.
app.get("/api/check-files", (req, res) => {
  const fs = require("fs");

  res.json({
    frontendPath: FRONTEND_PATH,
    analyzerExists: fs.existsSync(
      path.join(FRONTEND_PATH, "analyzer.html")
    ),
    scanExists: fs.existsSync(
      path.join(FRONTEND_PATH, "scan.html")
    )
  });
});

// Handle malformed JSON request bodies with a clear API response.
app.use((err, req, res, next) => {
  if (err instanceof SyntaxError && err.status === 400 && "body" in err) {
    return res.status(400).json({
      error: "Invalid JSON in request body."
    });
  }

  return next(err);
});

// JSON response for unknown API endpoints.
app.use("/api", (req, res) => {
  res.status(404).json({
    error: "API endpoint not found."
  });
});

// Friendly response for unknown frontend routes.
app.use((req, res) => {
  res.status(404).send(
    "Page not found. Open the Sentry dashboard at /"
  );
});

// Start the Node.js server.
app.listen(PORT, () => {
  console.log(`Sentry server running at http://localhost:${PORT}`);
});
