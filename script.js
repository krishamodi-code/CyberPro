// ==========================================
// CYBER PRO - MAIN JAVASCRIPT
// ==========================================


// ==========================================
// 1. PAGE NAVIGATION
// ==========================================

const navLinks = document.querySelectorAll(".nav-link");
const pages = document.querySelectorAll(".page-section");
const pageTitle = document.getElementById("page-title");

const pageNames = {
    dashboard: "Dashboard",
    checker: "Website Safety Checker",
    quiz: "Phishing Quiz",
    history: "Scan History",
    tips: "Cyber Tips"
};

function showPage(pageId) {
    pages.forEach(page => {
        page.classList.remove("active");
    });

    navLinks.forEach(link => {
        link.classList.remove("active");
    });

    const selectedPage = document.getElementById(pageId);

    if (!selectedPage) return;

    selectedPage.classList.add("active");
    pageTitle.textContent = pageNames[pageId] || "Cyber Pro";

    const activeLink = document.querySelector(
        `.nav-link[data-section="${pageId}"]`
    );

    if (activeLink) {
        activeLink.classList.add("active");
    }

    if (pageId === "history") {
        displayHistory();
    }
}

navLinks.forEach(link => {
    link.addEventListener("click", () => {
        showPage(link.dataset.section);
    });
});

document.querySelectorAll("[data-go]").forEach(element => {
    element.addEventListener("click", () => {
        showPage(element.dataset.go);
    });
});


// ==========================================
// 2. WEBSITE SAFETY CHECKER
// ==========================================

const websiteInput = document.getElementById("websiteURL");
const scanButton = document.getElementById("scanButton");
const inputError = document.getElementById("input-error");
const resultBox = document.getElementById("scan-result");

const shortenerDomains = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "cutt.ly",
    "ow.ly",
    "buff.ly"
];

const suspiciousWords = [
    "login",
    "verify",
    "account",
    "password",
    "secure",
    "update",
    "confirm",
    "banking",
    "wallet",
    "signin",
    "freegift",
    "prize"
];

function isIPAddress(hostname) {
    const parts = hostname.split(".");

    if (parts.length !== 4) {
        return false;
    }

    return parts.every(part => {
        if (!/^\d+$/.test(part)) {
            return false;
        }

        const number = Number(part);

        return number >= 0 && number <= 255;
    });
}

function getRiskLevel(score) {
    if (score >= 80) {
        return {
            label: "Fewer Warning Signs Found",
            color: "#36d9ed"
        };
    }

    if (score >= 50) {
        return {
            label: "Use Caution",
            color: "#ffc66d"
        };
    }

    return {
        label: "Multiple Warning Signs Found",
        color: "#ff7182"
    };
}

function analyseWebsite(rawInput) {

    let url;

    // Add HTTPS when the user does not enter a protocol.
    let formattedInput = rawInput.trim();

    if (!/^https?:\/\//i.test(formattedInput)) {
        formattedInput = "https://" + formattedInput;
    }

    try {
        url = new URL(formattedInput);
    } catch (error) {
        throw new Error("Please enter a valid website address.");
    }

    if (!["http:", "https:"].includes(url.protocol)) {
        throw new Error("Only HTTP and HTTPS website addresses are supported.");
    }

    const hostname = url.hostname.toLowerCase();

    if (
        !hostname ||
        !hostname.includes(".") ||
        hostname.startsWith(".") ||
        hostname.endsWith(".") ||
        hostname.split(".").some(part => !part)
    ) {
        throw new Error("Please enter a valid domain name, such as example.com.");
    }

    if (hostname.length > 253) {
        throw new Error("The website address is too long.");
    }

    let score = 50;
    const checks = [];

    // Check 1: HTTPS
    if (url.protocol === "https:") {
        score += 20;

        checks.push({
            good: true,
            title: "HTTPS Connection",
            message: "The address uses HTTPS. This indicates an encrypted connection."
        });
    } else {
        score -= 20;

        checks.push({
            good: false,
            title: "No HTTPS Connection",
            message: "The address uses HTTP instead of HTTPS. Information may not be encrypted in transit."
        });
    }

    // Check 2: IP address
    if (isIPAddress(hostname)) {
        score -= 25;

        checks.push({
            good: false,
            title: "IP Address Used",
            message: "The website uses a numerical IP address instead of a regular domain name."
        });
    } else {
        score += 10;

        checks.push({
            good: true,
            title: "Domain Name",
            message: "The address uses a domain name rather than a direct IPv4 address."
        });
    }

    // Check 3: Suspicious URL keywords
    const foundWords = suspiciousWords.filter(word =>
        url.href.toLowerCase().includes(word)
    );

    if (foundWords.length > 0) {
        score -= Math.min(foundWords.length * 8, 24);

        checks.push({
            good: false,
            title: "Suspicious Keywords",
            message: "The URL contains: " + foundWords.join(", ") +
                ". These words can appear in misleading links, but are not proof of fraud."
        });
    } else {
        score += 10;

        checks.push({
            good: true,
            title: "Keyword Check",
            message: "No selected suspicious keywords were detected in the URL."
        });
    }

    // Check 4: URL length
    if (url.href.length > 100) {
        score -= 15;

        checks.push({
            good: false,
            title: "Long Website Address",
            message: "The URL is unusually long. Long addresses can sometimes hide misleading information."
        });
    } else {
        score += 5;

        checks.push({
            good: true,
            title: "URL Length",
            message: "The website address is within the basic length guideline used by this checker."
        });
    }

    // Check 5: URL shortener
    const isShortened = shortenerDomains.some(domain =>
        hostname === domain || hostname.endsWith("." + domain)
    );

    if (isShortened) {
        score -= 20;

        checks.push({
            good: false,
            title: "URL Shortener Detected",
            message: "Shortened links hide the final destination. Verify the destination before opening."
        });
    } else {
        score += 5;

        checks.push({
            good: true,
            title: "Shortened Link Check",
            message: "The address does not match the common URL shorteners in this tool's list."
        });
    }

    // Check 6: @ symbol
    if (url.href.includes("@")) {
        score -= 20;

        checks.push({
            good: false,
            title: "Unusual @ Symbol",
            message: "The URL contains an @ symbol, which can make the real destination confusing."
        });
    } else {
        score += 5;

        checks.push({
            good: true,
            title: "URL Format",
            message: "No @ symbol was detected in the address."
        });
    }

    // Check 7: Punycode
    if (hostname.includes("xn--")) {
        score -= 15;

        checks.push({
            good: false,
            title: "Internationalised Domain",
            message: "The domain contains punycode. Carefully check for look-alike characters."
        });
    } else {
        score += 5;

        checks.push({
            good: true,
            title: "Domain Character Check",
            message: "No punycode prefix was detected in the domain."
        });
    }

    // Keep score between 0 and 100.
    score = Math.max(0, Math.min(100, score));

    return {
        url: url.href,
        hostname: hostname,
        score: score,
        checks: checks,
        level: getRiskLevel(score)
    };
}

function displayScanResult(result) {

    resultBox.classList.remove("hidden");

    document.getElementById("result-title").textContent =
        "Website Analysis Complete";

    document.getElementById("result-url").textContent = result.url;

    document.getElementById("score-number").textContent = result.score;

    document.getElementById("score-circle").style.borderColor =
        result.level.color;

    document.getElementById("result-status").textContent =
        result.level.label;

    document.getElementById("result-status").style.color =
        result.level.color;

    document.getElementById("score-bar").style.width =
        result.score + "%";

    document.getElementById("score-bar").style.background =
        result.level.color;

    const checksList = document.getElementById("checks-list");

    checksList.innerHTML = "";

    result.checks.forEach(check => {

        const item = document.createElement("div");
        item.className = "check-item";

        const mark = document.createElement("span");
        mark.className = "check-mark";
        mark.textContent = check.good ? "✓" : "⚠";
        mark.style.color = check.good ? "#36d99a" : "#ffb75e";

        const content = document.createElement("div");

        const title = document.createElement("strong");
        title.textContent = check.title;

        const message = document.createElement("p");
        message.textContent = check.message;

        content.appendChild(title);
        content.appendChild(message);

        item.appendChild(mark);
        item.appendChild(content);

        checksList.appendChild(item);
    });

    resultBox.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}

function saveScan(result) {

    let history = [];

    try {
        history = JSON.parse(
            localStorage.getItem("cyberProHistory") || "[]"
        );

        if (!Array.isArray(history)) {
            history = [];
        }
    } catch (error) {
        history = [];
    }

    history.unshift({
        url: result.url,
        score: result.score,
        label: result.level.label,
        date: new Date().toLocaleString()
    });

    // Keep only the latest 30 scans.
    history = history.slice(0, 30);

    localStorage.setItem(
        "cyberProHistory",
        JSON.stringify(history)
    );
}

scanButton.addEventListener("click", () => {

    const rawInput = websiteInput.value.trim();

    inputError.textContent = "";
    resultBox.classList.add("hidden");

    if (!rawInput) {
        inputError.textContent = "Please enter a website address.";
        return;
    }

    try {
        const result = analyseWebsite(rawInput);

        displayScanResult(result);
        saveScan(result);

    } catch (error) {
        inputError.textContent = error.message;
    }
});

websiteInput.addEventListener("keydown", event => {
    if (event.key === "Enter") {
        scanButton.click();
    }
});


// ==========================================
// 3. PHISHING AWARENESS QUIZ
// ==========================================

const questions = [
    {
        question: "You receive an email asking you to verify your bank password through an unfamiliar link. What should you do?",
        options: [
            "Click the link immediately",
            "Reply with your password",
            "Avoid the link and contact the bank through its official channel",
            "Forward the email to everyone"
        ],
        answer: 2,
        explanation: "Banks should not ask you to reveal your password through an unexpected email. Verify requests independently."
    },

    {
        question: "Which of these is a common sign of a phishing message?",
        options: [
            "Unexpected urgency and threats",
            "A message from a known contact that you verified",
            "A normal delivery notification you expected",
            "A saved document on your computer"
        ],
        answer: 0,
        explanation: "Phishing messages often create urgency to make people act without thinking."
    },

    {
        question: "What does HTTPS mainly indicate?",
        options: [
            "The website is always genuine",
            "The connection is encrypted",
            "The website cannot contain malware",
            "The website is government approved"
        ],
        answer: 1,
        explanation: "HTTPS encrypts the connection. It does not prove that the website itself is trustworthy."
    },

    {
        question: "What should you do if you receive an unexpected attachment?",
        options: [
            "Open it immediately",
            "Download it on every device",
            "Verify the sender and inspect the message before opening",
            "Share it publicly"
        ],
        answer: 2,
        explanation: "Unexpected attachments can contain harmful files. Verify the sender and context first."
    },

    {
        question: "What is two-factor authentication?",
        options: [
            "Using the same password twice",
            "Adding a second verification step",
            "Sharing a password with a friend",
            "Disabling account security"
        ],
        answer: 1,
        explanation: "Two-factor authentication adds another verification step beyond your password."
    }
];

let currentQuestion = 0;
let quizScore = 0;
let questionAnswered = false;

const questionCount = document.getElementById("question-count");
const questionText = document.getElementById("question-text");
const answerOptions = document.getElementById("answer-options");
const answerFeedback = document.getElementById("answer-feedback");
const nextQuestionButton = document.getElementById("next-question");

function loadQuestion() {

    questionAnswered = false;

    const question = questions[currentQuestion];

    questionCount.textContent =
        `QUESTION ${currentQuestion + 1} OF ${questions.length}`;

    document.getElementById("quiz-score").textContent =
        "Score: " + quizScore;

    document.getElementById("quiz-progress-bar").style.width =
        ((currentQuestion + 1) / questions.length * 100) + "%";

    questionText.textContent = question.question;

    answerFeedback.textContent = "";

    answerOptions.innerHTML = "";

    nextQuestionButton.disabled = true;

    question.options.forEach((option, index) => {

        const button = document.createElement("button");

        button.className = "answer-option";
        button.textContent = option;

        button.addEventListener("click", () => {
            selectAnswer(index, button);
        });

        answerOptions.appendChild(button);
    });
}

function selectAnswer(selectedIndex, selectedButton) {

    if (questionAnswered) return;

    questionAnswered = true;

    const question = questions[currentQuestion];

    const allButtons = answerOptions.querySelectorAll("button");

    allButtons.forEach(button => {
        button.disabled = true;
    });

    if (selectedIndex === question.answer) {

        quizScore++;

        selectedButton.classList.add("correct");

        answerFeedback.textContent =
            "✓ Correct! " + question.explanation;

        answerFeedback.style.color = "#36d99a";

    } else {

        selectedButton.classList.add("wrong");

        allButtons[question.answer].classList.add("correct");

        answerFeedback.textContent =
            "Not quite. " + question.explanation;

        answerFeedback.style.color = "#ffb75e";
    }

    document.getElementById("quiz-score").textContent =
        "Score: " + quizScore;

    nextQuestionButton.disabled = false;
}

nextQuestionButton.addEventListener("click", () => {

    if (!questionAnswered) return;

    currentQuestion++;

    if (currentQuestion < questions.length) {
        loadQuestion();
    } else {
        finishQuiz();
    }
});

function finishQuiz() {

    document.getElementById("quiz-box").classList.add("hidden");

    const finishBox = document.getElementById("quiz-finish");

    finishBox.classList.remove("hidden");

    document.getElementById("final-score").textContent =
        `You scored ${quizScore} out of ${questions.length}. ` +
        (quizScore === questions.length
            ? "Excellent work! You have strong phishing awareness."
            : "Keep learning and practising safe online habits!");
}

document.getElementById("restart-quiz").addEventListener("click", () => {

    currentQuestion = 0;
    quizScore = 0;

    document.getElementById("quiz-finish").classList.add("hidden");
    document.getElementById("quiz-box").classList.remove("hidden");

    loadQuestion();
});


// ==========================================
// 4. SCAN HISTORY
// ==========================================

function displayHistory() {

    const historyList = document.getElementById("history-list");

    let history = [];

    try {
        history = JSON.parse(
            localStorage.getItem("cyberProHistory") || "[]"
        );

        if (!Array.isArray(history)) {
            history = [];
        }
    } catch (error) {
        history = [];
    }

    historyList.innerHTML = "";

    if (history.length === 0) {

        historyList.innerHTML = `
            <div class="empty-state">
                <div style="font-size:35px; margin-bottom:12px;">📭</div>
                <h3>No Scan History Yet</h3>
                <p>Your previous website checks will appear here.</p>
            </div>
        `;

        return;
    }

    history.forEach(scan => {

        const item = document.createElement("div");
        item.className = "history-item";

        const information = document.createElement("div");

        const website = document.createElement("h4");
        website.textContent = scan.url;

        const date = document.createElement("p");
        date.textContent = scan.date;

        information.appendChild(website);
        information.appendChild(date);

        const score = document.createElement("span");
        score.className = "history-score";
        score.textContent = scan.score + "/100";

        if (scan.score >= 80) {
            score.style.color = "#36d9ed";
        } else if (scan.score >= 50) {
            score.style.color = "#ffc66d";
        } else {
            score.style.color = "#ff7182";
        }

        item.appendChild(information);
        item.appendChild(score);

        historyList.appendChild(item);
    });
}

document.getElementById("clear-history").addEventListener("click", () => {

    const confirmed = confirm(
        "Are you sure you want to delete all scan history?"
    );

    if (confirmed) {
        localStorage.removeItem("cyberProHistory");
        displayHistory();
    }
});


// ==========================================
// 5. CYBER TIPS GENERATOR
// ==========================================

const cyberTips = [
    {
        title: "Think Before You Click!",
        description: "Avoid clicking unexpected links. Check the website address carefully before opening it."
    },

    {
        title: "Protect Your Passwords!",
        description: "Use long and unique passwords for every important online account."
    },

    {
        title: "Enable Two-Factor Authentication!",
        description: "Add another verification step to protect your accounts from unauthorised access."
    },

    {
        title: "Keep Your Devices Updated!",
        description: "Install software and operating system updates to fix known security weaknesses."
    },

    {
        title: "Be Careful with Public Wi-Fi!",
        description: "Avoid accessing sensitive accounts on untrusted public networks."
    },

    {
        title: "Never Share OTPs!",
        description: "Do not share one-time passwords or verification codes with anyone."
    },

    {
        title: "Check Website Addresses!",
        description: "Look for spelling mistakes, unusual domains and misleading website links."
    },

    {
        title: "Avoid Unknown Downloads!",
        description: "Download software and files only from sources you trust."
    },

    {
        title: "Back Up Important Data!",
        description: "Keep secure backups of important files in case of accidental loss or cyberattacks."
    },

    {
        title: "Watch Out for Phishing!",
        description: "Be suspicious of unexpected messages that demand urgent action or personal details."
    }
];

let previousTipIndex = -1;

function generateTip() {

    let randomIndex;

    do {
        randomIndex = Math.floor(Math.random() * cyberTips.length);
    } while (
        randomIndex === previousTipIndex &&
        cyberTips.length > 1
    );

    previousTipIndex = randomIndex;

    const tip = cyberTips[randomIndex];

    document.getElementById("daily-tip").textContent = tip.title;

    document.getElementById("daily-tip-description").textContent =
        tip.description;
}

document.getElementById("new-tip").addEventListener("click", generateTip);


// ==========================================
// 6. INITIALISE CYBER PRO
// ==========================================

loadQuestion();
displayHistory();
generateTip();

console.log("Cyber Pro loaded successfully!");