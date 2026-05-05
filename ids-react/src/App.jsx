import "./App.css";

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

const buildUserStats = (logs) => {
  return logs.reduce((stats, { username, ip, status }) => {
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
  }, {});
};

const getTotalLogins = (logs) => ({
  success: logs.filter(({ status }) => status === "success").length,
  failed: logs.filter(({ status }) => status === "failed").length,
});

// Brute force attacks are dangerous because repeated login attempts can
// eventually crack weak passwords and expose user accounts.
// IP hopping can indicate account compromise because one account suddenly
// appears from multiple source IP addresses.
const detectSuspiciousUsers = (userStats) => {
  const suspicious = {};

  Object.entries(userStats).forEach(([username, stats]) => {
    const reasons = [];
    if (stats.failed >= 3) reasons.push("Brute Force Suspect");
    if (stats.ips.size > 1) reasons.push("IP Hopping Suspect");
    if (reasons.length > 0) suspicious[username] = reasons;
  });

  return suspicious;
};

const calculateRiskScores = (userStats) => {
  const scores = {};

  Object.entries(userStats).forEach(([username, stats]) => {
    const ipChangeScore = stats.ips.size > 1 ? 3 : 0;
    scores[username] = stats.failed * 2 + stats.success + ipChangeScore;
  });

  return scores;
};

const getTopRiskUsers = (riskScores, topN = 2) => {
  return Object.entries(riskScores)
    .sort((a, b) => b[1] - a[1])
    .slice(0, topN);
};

function App() {
  const userStats = buildUserStats(loginLogs);
  const totals = getTotalLogins(loginLogs);
  const suspiciousUsers = detectSuspiciousUsers(userStats);
  const riskScores = calculateRiskScores(userStats);
  const topUsers = getTopRiskUsers(riskScores);

  return (
    <main className="container">
      <header className="header">
        <h1>Mini Intrusion Detection System (IDS)</h1>
        <p>
          Student: <strong>DANIYAL SAQIB</strong> | Roll Number:{" "}
          <strong>f2023266481</strong>
        </p>
      </header>

      <section className="cards">
        <article className="card">
          <h2>Log Analysis</h2>
          <p>Total Success Logins: {totals.success}</p>
          <p>Total Failed Logins: {totals.failed}</p>
        </article>

        <article className="card">
          <h2>Top 2 High Risk Users</h2>
          <ul>
            {topUsers.map(([user, score], index) => (
              <li key={user}>
                {index + 1}. {user} ({score})
              </li>
            ))}
          </ul>
        </article>

        <article className="card">
          <h2>Recommended Actions</h2>
          <ul>
            <li>Lock accounts after 3 failed attempts</li>
            <li>Implement Multi-Factor Authentication</li>
            <li>Monitor suspicious IP addresses</li>
          </ul>
        </article>
      </section>

      <section className="panel">
        <h2>Login Attempts Per User</h2>
        <table>
          <thead>
            <tr>
              <th>User</th>
              <th>Attempts</th>
              <th>Success</th>
              <th>Failed</th>
              <th>Distinct IPs</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(userStats).map(([user, stats]) => (
              <tr key={user}>
                <td>{user}</td>
                <td>{stats.attempts}</td>
                <td>{stats.success}</td>
                <td>{stats.failed}</td>
                <td>{stats.ips.size}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section className="panel">
        <h2>Suspicious Users Detected</h2>
        <ul>
          {Object.entries(suspiciousUsers).flatMap(([user, reasons]) =>
            reasons.map((reason) => (
              <li key={`${user}-${reason}`}>
                {user} - {reason}
              </li>
            ))
          )}
        </ul>
      </section>

      <section className="panel">
        <h2>User Risk Scores</h2>
        <table>
          <thead>
            <tr>
              <th>User</th>
              <th>Risk Score</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(riskScores).map(([user, score]) => (
              <tr key={user}>
                <td>{user}</td>
                <td>{score}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </main>
  );
}

export default App;
