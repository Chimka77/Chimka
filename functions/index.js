// For Firebase Functions v2 (recommended)
const { onCall } = require('firebase-functions/v2/https');

exports.askMax = onCall(async (request) => {
  // This reads from GitHub Secrets automatically
  const apiKey = process.env.GEMINI_API_KEY;
  
  const response = await fetch(
    `https://generativelanguage.googleapis.com/v1beta/models/gemini-1.5-flash:generateContent?key=${apiKey}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        contents: [{ parts: [{ text: request.data.message }] }]
      })
    }
  );
  
  const result = await response.json();
  return result.candidates[0].content.parts[0].text;
});
