import { useState } from "react";
import "./App.css";

function App() {

  const [url,setUrl] = useState("");
  const [results,setResults] = useState([]);
  const [score,setScore] = useState(null);
  const [history,setHistory] = useState([]);

  const scanWebsite = async () => {

    const res = await fetch("http://127.0.0.1:5000/scan",{
      method:"POST",
      headers:{
        "Content-Type":"application/json"
      },
      body:JSON.stringify({url:url})
    });

    const data = await res.json();

    setResults(data.vulnerabilities);
    setScore(data.score);
  };


  const loadHistory = async () => {

    const res = await fetch("http://127.0.0.1:5000/results");
    const data = await res.json();

    setHistory(data);
  };


  const getClass = (severity) => {

    if(severity==="High") return "high";
    if(severity==="Medium") return "medium";
    return "low";
  };


  return (

    <div className="container">

      <h1 className="title">Web Security Analyzer</h1>
      <p className="subtitle">
        Scan websites for security misconfigurations
      </p>

      <div className="scan-card">

        <input
          type="text"
          placeholder="Enter website URL (example.com)"
          value={url}
          onChange={(e)=>setUrl(e.target.value)}
        />

        <button onClick={scanWebsite}>
          Scan Website
        </button>

      </div>


      {score !== null && (

        <div className="score-card">

          <h2>Security Score</h2>

          <div className="progress">

            <div
              className="progress-fill"
              style={{width:`${score}%`}}
            ></div>

          </div>

          <p>{score}% Secure</p>

        </div>

      )}


      <div className="results">

        <h2>Detected Vulnerabilities</h2>

        {results.map((r,i)=>(

          <div key={i} className={`card ${getClass(r[1])}`}>

            <div className="vuln-name">
              {r[0]}
            </div>

            <div className="severity">
              {r[1]}
            </div>

          </div>

        ))}

      </div>


      <button className="history-btn" onClick={loadHistory}>
        View Scan History
      </button>


      <div className="history">

        {history.map((h)=>(

          <div key={h.id} className="history-item">

            <span>{h.url}</span>

            <span>{h.vulnerability}</span>

            <span className={`badge ${getClass(h.severity)}`}>
              {h.severity}
            </span>

          </div>

        ))}

      </div>

    </div>

  );
}

export default App;
