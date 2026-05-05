// Web Technologies - Graded Assignment 3
// Student Name: DANIYAL SAQIB
// Roll Number: f2023266481

const loginLogs = [
  { username: "ali", ip: "192.168.1.2", status: "failed" },
  { username: "sara", ip: "192.168.1.3", status: "success" },
  { username: "ali", ip: "192.168.1.2", status: "failed" },
  { username: "john", ip: "10.0.0.5", status: "failed" },
  { username: "ali", ip: "192.168.1.2", status: "failed" },
  { username: "sara", ip: "192.168.1.4", status: "failed" },
  { username: "john", ip: "10.0.0.5", status: "success" },
  { username: "mike", ip: "172.16.0.2", status: "failed" },
  { username: "mike", ip: "172.16.0.2", status: "failed" },
  { username: "mike", ip: "172.16.0.2", status: "failed" },
  { username: "sara", ip: "192.168.1.4", status: "success" },
];

/**
 * Builds per-user analytics in one pass.
 * Uses object + arrays internally to stay scalable for API-sized datasets.
 */
const buildUserStats = (logs) => {
  return logs.reduce(
    (stats, { username, ip, status }) => {
      if (!stats[username]) {
        stats[username] = {
          attempts: 0,
          success: 0,
          failed: 0,
          ips: new Set(),
        };
      }

      stats[username].attempts += 1;
      stats[username].ips.add(ip);

      if (status === "success") stats[username].success += 1;
      if (status === "failed") stats[username].failed += 1;

      return stats;
    },
    {}
  );
};

const getTotalLogins = (logs) => {
  const success = logs.filter(({ status }) => status === "success").length;
  const failed = logs.filter(({ status }) => status === "failed").length;
  return { success, failed };
};

/**
 * Brute force attacks are dangerous because repeated password guesses can
 * eventually break weak credentials and give attackers unauthorized access.
 *
 * IP hopping may indicate account compromise because sudden use of multiple
 * source IPs for one user can mean stolen credentials are being used from
 * different locations/devices.
 */
const detectSuspiciousUsers = (userStats) => {
  const suspicious = {};

  Object.entries(userStats).forEach(([username, stats]) => {
    const reasons = [];
    if (stats.failed >= 3) reasons.push("Brute Force Suspect");
    if (stats.ips.size > 1) reasons.push("IP Hopping Suspect");
    if (reasons.length) suspicious[username] = reasons;
  });

  return suspicious;
};

const calculateRiskScores = (userStats) => {
  const riskScores = {};

  Object.entries(userStats).forEach(([username, stats]) => {
    const ipChangeScore = stats.ips.size > 1 ? 3 : 0;
    riskScores[username] = stats.failed * 2 + stats.success * 1 + ipChangeScore;
  });

  return riskScores;
};

const getTopRiskUsers = (riskScores, topN = 2) => {
  return Object.entries(riskScores)
    .sort((a, b) => b[1] - a[1])
    .slice(0, topN);
};

const printTask1Output = (logs, userStats) => {
  const { success, failed } = getTotalLogins(logs);
  console.log("Task 1 - Log Analysis");
  console.log(`Total Success Logins: ${success}`);
  console.log(`Total Failed Logins: ${failed}`);
  console.log("Login Attempts Per User:");
  Object.entries(userStats).forEach(([user, stats]) => {
    console.log(`${user} : ${stats.attempts}`);
  });
  console.log("");
};

const printTask2Output = (suspiciousUsers) => {
  console.log("Task 2 - Suspicious Behavior Detection");
  console.log("Suspicious Users Detected:");
  Object.entries(suspiciousUsers).forEach(([user, reasons]) => {
    reasons.forEach((reason) => console.log(`${user} -> ${reason}`));
  });
  console.log("");
};

const printTask3Output = (riskScores, topUsers) => {
  console.log("Task 3 - Risk Score Calculation");
  console.log("User Risk Scores:");
  Object.entries(riskScores).forEach(([user, score]) => {
    console.log(`${user} : ${score}`);
  });
  console.log("Top 2 Highest Risk Users:");
  topUsers.forEach(([user, score], index) => {
    console.log(`${index + 1}. ${user} (${score})`);
  });
  console.log("");
};

const printTask4SecurityReport = (riskScores, topUsers, suspiciousUsers, userStats) => {
  console.log("---- SECURITY REPORT ----");
  console.log("Student: DANIYAL SAQIB");
  console.log("Roll Number: f2023266481");
  console.log("High Risk Users:");
  topUsers.forEach(([user], index) => console.log(`${index + 1}. ${user}`));

  console.log("User Risk Scores:");
  Object.entries(riskScores).forEach(([user, score]) => {
    console.log(`${user} : ${score}`);
  });

  console.log("Suspicious Users Detected:");
  Object.entries(suspiciousUsers).forEach(([user, reasons]) => {
    reasons.forEach((reason) => console.log(`${user} -> ${reason}`));
  });

  console.log("Login Attempts Per User:");
  Object.entries(userStats).forEach(([user, stats]) => {
    console.log(`${user} : ${stats.attempts}`);
  });

  console.log("Recommended Security Actions:");
  console.log("1. Lock accounts after 3 failed attempts");
  console.log("2. Implement Multi-Factor Authentication");
  console.log("3. Monitor suspicious IP addresses");
};

const runIDS = (logs) => {
  const userStats = buildUserStats(logs);
  const suspiciousUsers = detectSuspiciousUsers(userStats);
  const riskScores = calculateRiskScores(userStats);
  const topUsers = getTopRiskUsers(riskScores, 2);

  printTask1Output(logs, userStats);
  printTask2Output(suspiciousUsers);
  printTask3Output(riskScores, topUsers);
  printTask4SecurityReport(riskScores, topUsers, suspiciousUsers, userStats);
};

runIDS(loginLogs);
