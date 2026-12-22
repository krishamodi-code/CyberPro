
// ==========================================
// CYBER PRO - MAIN JAVASCRIPT
// ==========================================

// PAGE NAVIGATION

const pageTitles = {
    dashboard: "Dashboard",
    website: "Website Safety Checker",
    password: "Password Strength Checker",
    quiz: "Phishing Awareness Quiz",
    history: "Scan History",
    tips: "Cyber Tips Generator"
};

function showPage(pageId) {
    document.querySelectorAll(".page").forEach(page => page.classList.remove("active"));
    document.querySelectorAll(".nav-link").forEach(button => button.classList.remove("active"));

    const page = document.getElementById(pageId);
    if (!page) return;

    page.classList.add("active");

    const button = document.querySelector(`.nav-link[data-page="${pageId}"]`);
    if (button) button.classList.add("active");

    document.getElementById("page-title").textContent = pageTitles[pageId];

    if (pageId === "history") displayHistory();
    if (pageId === "dashboard") updateDashboard();
}

document.querySelectorAll(".nav-link").forEach(button => {
    button.addEventListener("click", () => showPage(button.dataset.page));
});

document.querySelectorAll("[data-open]").forEach(card => {
    card.addEventListener("click", () => showPage(card.dataset.open));
});


// ==========================================
// WEBSITE SAFETY CHECKER
// ==========================================

const urlInput = document.getElementById("url");
const websiteResult = document.getElementById("website-result");

function analyzeURL(input) {
    let url;

    try {
        let cleaned = input.trim();

        if (!/^https?:\/\//i.test(cleaned)) {
            cleaned = "https://" + cleaned;
        }

        url = new URL(cleaned);

        if (!["http:", "https:"].includes(url.protocol) ||
            !url.hostname || !url.hostname.includes(".")) {
            throw new Error("Invalid URL");
        }

    } catch (error) {
        return { valid: false, message: "Please enter a valid website URL." };
    }

    const host = url.hostname.toLowerCase();
    const fullURL = url.href.toLowerCase();
    const domainParts = host.split(".");
    const mainDomain = domainParts.length >= 2
        ? domainParts[domainParts.length - 2]
        : host;

    let risk = 0;
    const warnings = [];

    function addRisk(points, message) {
        risk += points;
        warnings.push(message);
    }

    // 1. HTTP connection
    if (url.protocol === "http:") {
        addRisk(15, "⚠️ The website uses HTTP instead of HTTPS.");
    } else {
        warnings.push("✓ HTTPS encryption is present. This does not prove legitimacy.");
    }

    // 2. IP address
    const isIPv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);

    if (isIPv4) {
        addRisk(30, "⚠️ The website uses an IP address instead of a normal domain.");
    }

    // 3. URL credentials or @ sign
    if (url.username || url.password) {
        addRisk(30, "⚠️ The URL contains embedded username or password information.");
    }

    if (url.href.split("?")[0].includes("@")) {
        addRisk(25, "⚠️ The URL contains an unusual @ symbol.");
    }

    // 4. Punycode
    if (host.includes("xn--")) {
        addRisk(25, "⚠️ The domain contains encoded characters (punycode).");
    }

    // 5. Many subdomains
    if (domainParts.length >= 5) {
        addRisk(15, "⚠️ The domain contains many subdomain sections.");
    }

    // 6. Unusually short domain with no vowels
    // This is only a heuristic. Some legitimate domains also match it.
    if (
        mainDomain.length >= 3 &&
        mainDomain.length <= 5 &&
        /^[a-z]+$/i.test(mainDomain) &&
        !/[aeiou]/i.test(mainDomain)
    ) {
        addRisk(20, "⚠️ The main domain is unusually short and contains no vowels.");
    }

    // 7. Very short or unusual subdomain
    const subdomains = domainParts.slice(0, -2);

    if (subdomains.some(part => part.length === 1 && part !== "www")) {
        addRisk(10, "⚠️ The website uses a very short subdomain.");
    }

    // 8. Suspicious words in domain
    const suspiciousWords = [
        "login", "verify", "secure", "account",
        "banking", "password", "signin", "confirm",
        "wallet", "payment", "update", "freegift",
        "claim", "support"
    ];

    const matchedWords = suspiciousWords.filter(word =>
        host.split(/[.-]/).includes(word)
    );

    if (matchedWords.length > 0) {
        addRisk(Math.min(matchedWords.length * 5, 20),
            "⚠️ Suspicious words found in the domain: " + matchedWords.join(", "));
    }

    // 9. Sensitive-looking URL paths
    const suspiciousPaths = [
        "/login", "/verify", "/account",
        "/password", "/signin", "/confirm",
        "/secure", "/update"
    ];

    if (suspiciousPaths.some(path => url.pathname.toLowerCase().includes(path))) {
        addRisk(15, "⚠️ The website path contains a sensitive login or verification keyword.");
    }

    // 10. URL shorteners
    const shorteners = [
        "bit.ly", "tinyurl.com", "t.co",
        "is.gd", "cutt.ly", "rb.gy",
        "shorturl.at", "rebrand.ly"
    ];

    if (shorteners.includes(host)) {
        addRisk(25, "⚠️ This is a URL shortening service. Its final destination is hidden.");
    }

    // 11. Long URL
    if (fullURL.length > 100) {
        addRisk(10, "⚠️ The URL is unusually long.");
    }

    // 12. Many hyphens
    const hyphens = (host.match(/-/g) || []).length;

    if (hyphens >= 3) {
        addRisk(15, "⚠️ The domain contains several hyphens.");
    }

    // 13. Unusual top-level domain
    const unusualTLDs = [
        "zip", "mov", "click", "top",
        "work", "gq", "tk", "ml", "cf"
    ];

    const tld = host.split(".").pop();

    if (unusualTLDs.includes(tld)) {
        addRisk(15, "⚠️ The domain uses a top-level domain that may warrant extra scrutiny.");
    }

    // 14. Redirect parameters
    const redirectParameters = [
        "redirect", "redirect_url", "return",
        "return_url", "next", "url", "continue"
    ];

    if (redirectParameters.some(parameter => url.searchParams.has(parameter))) {
        addRisk(15, "⚠️ The URL contains a redirect parameter.");
    }

    // 15. Many numbers in domain
    const digits = (host.match(/\d/g) || []).length;

    if (digits >= 5 && !isIPv4) {
        addRisk(10, "⚠️ The domain contains an unusually large number of digits.");
    }

    risk = Math.min(risk, 100);

    let status;
    let message;

    if (risk >= 50) {
        status = "High Risk Indicators";
        message = "Several warning signs were detected. Avoid entering personal or payment information until independently verified.";
    } else if (risk >= 25) {
        status = "Suspicious Website";
        message = "Some suspicious characteristics were detected. Check the website carefully before using it.";
    } else {
        status = "No Obvious Warning Signs";
        message = "Few warning signs were detected. This does not confirm that the website is safe.";
    }

    if (warnings.length === 1) {
        warnings.push("ℹ️ No other warning patterns were detected by this basic checker.");
    }

    return {
        valid: true,
        url: url.href,
        score: risk,
        status,
        message,
        warnings
    };
}


// ==========================================
// SCAN HISTORY
// ==========================================

function getHistory() {
    try {
        return JSON.parse(localStorage.getItem("cyberProHistory")) || [];
    } catch (error) {
        return [];
    }
}

function saveWebsiteScan(result) {
    const history = getHistory();

    history.unshift({
        url: result.url,
        score: result.score,
        status: result.status,
        date: new Date().toLocaleString()
    });

    localStorage.setItem("cyberProHistory", JSON.stringify(history.slice(0, 50)));
}


// ==========================================
// DISPLAY WEBSITE RESULTS
// ==========================================

function checkWebsite() {
    const input = urlInput.value.trim();

    if (!input) {
        alert("Please enter a website URL.");
        return;
    }

    const result = analyzeURL(input);

    if (!result.valid) {
        alert(result.message);
        return;
    }

    websiteResult.classList.remove("hidden");

    document.getElementById("website-status").textContent = result.status;
    document.getElementById("website-message").textContent = result.message;
    document.getElementById("website-score").textContent = result.score + "%";

    const bar = document.getElementById("website-score-bar");
    const circle = document.querySelector(".score-circle");

    bar.style.width = result.score + "%";

    let color = "#42d6a0";

    if (result.score >= 50) color = "#ff7777";
    else if (result.score >= 25) color = "#f0b84d";

    bar.style.background = color;
    circle.style.borderColor = color;
    document.getElementById("website-score").style.color = color;

    const checks = document.getElementById("website-checks");
    checks.innerHTML = "";

    result.warnings.forEach(warning => {
        const item = document.createElement("li");
        item.textContent = warning;
        checks.appendChild(item);
    });

    saveWebsiteScan(result);
    updateDashboard();
}

document.getElementById("check-website").addEventListener("click", checkWebsite);

urlInput.addEventListener("keydown", event => {
    if (event.key === "Enter") checkWebsite();
});


// ==========================================
// PASSWORD STRENGTH CHECKER
// ==========================================

function checkPassword() {
    const password = document.getElementById("password-input").value;
    const bar = document.getElementById("password-bar");
    const strength = document.getElementById("password-strength");
    const feedback = document.getElementById("password-feedback");
    const requirements = document.getElementById("password-requirements");

    if (!password) {
        strength.textContent = "Strength: Not Checked";
        feedback.textContent = "Enter a password to analyze its strength.";
        bar.style.width = "0%";
        requirements.innerHTML = "";
        return;
    }

    const checks = [
        { test: password.length >= 8, text: "At least 8 characters" },
        { test: password.length >= 12, text: "At least 12 characters" },
        { test: /[A-Z]/.test(password) && /[a-z]/.test(password), text: "Uppercase and lowercase letters" },
        { test: /\d/.test(password), text: "At least one number" },
        { test: /[^A-Za-z0-9]/.test(password), text: "At least one special character" }
    ];

    let score = checks.filter(check => check.test).length;

    const commonPasswords = [
        "password", "password123", "12345678",
        "123456789", "qwerty", "admin",
        "admin123", "iloveyou", "welcome", "letmein", "abc123"
    ];

    const lower = password.toLowerCase();
    const common = commonPasswords.includes(lower);
    const repeated = /(.)\1{3,}/.test(password);
    const sequence = /12345|23456|34567|45678|56789|abcdef|qwerty/i.test(password);

    if (common || repeated || sequence) score = Math.min(score, 1);

    let label, color, percentage;

    if (common || repeated || sequence || password.length < 8) {
        label = "Weak";
        color = "#ff7777";
        percentage = 20;
    } else if (score <= 2) {
        label = "Weak";
        color = "#ff7777";
        percentage = 30;
    } else if (score === 3) {
        label = "Moderate";
        color = "#f0b84d";
        percentage = 55;
    } else if (score === 4) {
        label = "Strong";
        color = "#5685ff";
        percentage = 80;
    } else {
        label = "Very Strong";
        color = "#42d6a0";
        percentage = 100;
    }

    strength.textContent = "Strength: " + label;
    strength.style.color = color;
    feedback.textContent = "Your password meets " + score + " out of 5 basic security checks.";
    bar.style.width = percentage + "%";
    bar.style.background = color;

    requirements.innerHTML = "";

    checks.forEach(check => {
        const item = document.createElement("li");
        item.textContent = (check.test ? "✓ " : "✗ ") + check.text;
        item.style.color = check.test ? "#42d6a0" : "#9aa8c2";
        requirements.appendChild(item);
    });

    if (common || repeated || sequence) {
        const warning = document.createElement("li");
        warning.textContent = "⚠️ Avoid common passwords, repeated characters, and simple sequences.";
        warning.style.color = "#ff7777";
        requirements.appendChild(warning);
    }

    // Count one check when the user finishes typing, not on every keystroke.
    clearTimeout(window.passwordCountTimer);

    window.passwordCountTimer = setTimeout(() => {
        if (password === document.getElementById("password-input").value) {
            const count = Number(localStorage.getItem("cyberProPasswordChecks") || 0) + 1;
            localStorage.setItem("cyberProPasswordChecks", count);
            updateDashboard();
        }
    }, 800);
}

document.getElementById("password-input").addEventListener("input", checkPassword);

document.getElementById("toggle-password").addEventListener("click", () => {
    const input = document.getElementById("password-input");
    const button = document.getElementById("toggle-password");

    if (input.type === "password") {
        input.type = "text";
        button.textContent = "Hide";
    } else {
        input.type = "password";
        button.textContent = "Show";
    }
});


// ==========================================
// PHISHING QUIZ
// ==========================================

const quizQuestions = [
    {
        question: "You receive an email saying your bank account will be blocked unless you click a link. What should you do?",
        options: ["Click the link immediately", "Reply with your password", "Contact the bank using its official contact details", "Forward the email to friends"],
        answer: 2,
        explanation: "Verify urgent messages through the bank's official website or contact number."
    },
    {
        question: "Which of these is a warning sign of phishing?",
        options: ["An unexpected urgent request for personal information", "A familiar sender you have verified", "A normal receipt from a recent purchase", "A website opened through its official app"],
        answer: 0,
        explanation: "Unexpected urgency and requests for sensitive information are common phishing warning signs."
    },
    {
        question: "What does HTTPS indicate?",
        options: ["The website is guaranteed safe", "The connection is encrypted", "The website cannot be hacked", "The website is officially verified"],
        answer: 1,
        explanation: "HTTPS encrypts the connection. It does not prove that the website owner is trustworthy."
    },
    {
        question: "What should you do if you receive a suspicious attachment?",
        options: ["Open it to check", "Download it on every device", "Share it with others", "Avoid opening it and verify the sender"],
        answer: 3,
        explanation: "Unexpected attachments may contain malware. Verify the sender before opening anything."
    },
    {
        question: "Which is the safest password practice?",
        options: ["Use your birth date", "Reuse the same password everywhere", "Use a unique, long password for each account", "Share passwords with friends"],
        answer: 2,
        explanation: "Unique and long passwords reduce the impact of an account compromise."
    }
];

let currentQuestion = 0;
let quizScore = 0;
let answered = false;

function loadQuestion() {
    const question = quizQuestions[currentQuestion];

    document.getElementById("quiz-progress").textContent =
        "Question " + (currentQuestion + 1) + " of " + quizQuestions.length;

    document.getElementById("quiz-score").textContent = "Score: " + quizScore;
    document.getElementById("quiz-question").textContent = question.question;

    const container = document.getElementById("quiz-options");
    container.innerHTML = "";

    document.getElementById("quiz-feedback").textContent = "";
    document.getElementById("next-question").classList.add("hidden");
    document.getElementById("restart-quiz").classList.add("hidden");

    answered = false;

    question.options.forEach((option, index) => {
        const button = document.createElement("button");
        button.className = "quiz-option";
        button.textContent = option;
        button.addEventListener("click", () => selectAnswer(index, button));
        container.appendChild(button);
    });
}

function selectAnswer(selectedIndex, selectedButton) {
    if (answered) return;

    answered = true;

    const question = quizQuestions[currentQuestion];
    const options = document.querySelectorAll(".quiz-option");

    options.forEach(button => button.disabled = true);

    if (selectedIndex === question.answer) {
        quizScore++;
        selectedButton.classList.add("correct");
        document.getElementById("quiz-feedback").textContent = "✓ Correct! " + question.explanation;
    } else {
        selectedButton.classList.add("wrong");
        options[question.answer].classList.add("correct");
        document.getElementById("quiz-feedback").textContent = "✗ Incorrect. " + question.explanation;
    }

    document.getElementById("quiz-score").textContent = "Score: " + quizScore;

    if (currentQuestion === quizQuestions.length - 1) {
        document.getElementById("restart-quiz").classList.remove("hidden");
        document.getElementById("quiz-feedback").textContent +=
            " Final score: " + quizScore + " / " + quizQuestions.length;

        const attempts = Number(localStorage.getItem("cyberProQuizAttempts") || 0) + 1;
        localStorage.setItem("cyberProQuizAttempts", attempts);
        updateDashboard();
    } else {
        document.getElementById("next-question").classList.remove("hidden");
    }
}

document.getElementById("next-question").addEventListener("click", () => {
    currentQuestion++;
    loadQuestion();
});

document.getElementById("restart-quiz").addEventListener("click", () => {
    currentQuestion = 0;
    quizScore = 0;
    loadQuestion();
});


// ==========================================
// SCAN HISTORY
// ==========================================

function displayHistory() {
    const history = getHistory();
    const container = document.getElementById("history-list");
    container.innerHTML = "";

    if (history.length === 0) {
        container.innerHTML = '<p class="empty-message">No website scans yet. Analyze a website to see your history here.</p>';
        return;
    }

    history.forEach(item => {
        const row = document.createElement("div");
        row.className = "history-item";

        const details = document.createElement("div");
        const url = document.createElement("p");
        const date = document.createElement("small");

        url.textContent = item.url;
        date.textContent = item.date;

        details.appendChild(url);
        details.appendChild(date);

        const risk = document.createElement("span");
        risk.className = "history-risk";
        risk.textContent = item.score + "% risk";

        risk.style.color = item.score >= 50
            ? "#ff7777"
            : item.score >= 25
                ? "#f0b84d"
                : "#42d6a0";

        row.appendChild(details);
        row.appendChild(risk);
        container.appendChild(row);
    });
}

document.getElementById("clear-history").addEventListener("click", () => {
    if (confirm("Are you sure you want to clear all website scan history?")) {
        localStorage.removeItem("cyberProHistory");
        displayHistory();
        updateDashboard();
    }
});


// ==========================================
// CYBER TIPS GENERATOR
// ==========================================

const cyberTips = [
    "Never share your OTP, even with someone claiming to be from your bank.",
    "Use a unique and strong password for every important account.",
    "Enable two-factor authentication wherever possible.",
    "Avoid clicking suspicious links in emails and text messages.",
    "Always check the website address before entering personal information.",
    "Keep your operating system, browser, and applications updated.",
    "Avoid accessing sensitive accounts through public Wi-Fi.",
    "Never download attachments from unknown or suspicious senders.",
    "Back up your important files regularly.",
    "Use a password manager to create and store unique passwords.",
    "Think carefully before sharing personal information online.",
    "Log out of your accounts when using shared computers."
];

document.getElementById("generate-tip").addEventListener("click", () => {
    const randomIndex = Math.floor(Math.random() * cyberTips.length);
    document.getElementById("tip-text").textContent = cyberTips[randomIndex];
});


// ==========================================
// DASHBOARD STATISTICS
// ==========================================

function updateDashboard() {
    const history = getHistory();

    document.getElementById("total-scans").textContent = history.length;

    document.getElementById("risky-scans").textContent =
        history.filter(item => item.score >= 50).length;

    document.getElementById("password-checks").textContent =
        Number(localStorage.getItem("cyberProPasswordChecks") || 0);

    document.getElementById("quiz-attempts").textContent =
        Number(localStorage.getItem("cyberProQuizAttempts") || 0);
}


// ==========================================
// INITIALIZATION
// ==========================================

loadQuestion();
updateDashboard();
displayHistory();
