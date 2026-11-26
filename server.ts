import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import { createServer as createViteServer } from 'vite';
import {
  evaluateEmailThreat,
  inspectUrlRisk,
  buildAdaptiveMlModel,
  WhitelistRecord,
  MlFeedbackRecord,
} from './src/utils/spamDetection.ts';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
const PORT = 3000;

app.use(express.json({ limit: '1mb' }));

// POST /api/analyze-email & /api/v1/emails/classify:
// Multinomial Naive Bayes & Heuristic Machine Learning Email Spam/Phishing Classification Engine
const classifyEmailHandler: express.RequestHandler = async (req, res) => {
  try {
    const {
      senderEmail = '',
      subject = '',
      body = '',
      whitelist = [],
      mlFeedback = [],
    } = req.body || {};

    if (!subject.trim() && !body.trim()) {
      return res.status(400).json({ error: 'Email subject or message body is required for analysis.' });
    }

    const safeWhitelist: WhitelistRecord[] = Array.isArray(whitelist) ? whitelist : [];
    const safeFeedback: MlFeedbackRecord[] = Array.isArray(mlFeedback) ? mlFeedback : [];

    const mlResult = evaluateEmailThreat({
      senderEmail,
      subject,
      body,
      whitelist: safeWhitelist,
      mlFeedback: safeFeedback,
    });

    const adaptiveSummary = buildAdaptiveMlModel(safeFeedback);

    return res.json({
      ...mlResult,
      mlModelStats: {
        totalFeedbackSamples: adaptiveSummary.totalFeedbackSamples,
        vocabularySize: adaptiveSummary.vocabularySize,
        correctionCount: adaptiveSummary.correctionCount,
      },
      engine: 'Multinomial Naive Bayes ML Classification Engine',
    });
  } catch (error: any) {
    console.error('Error in ML email classification endpoint:', error);
    return res.status(500).json({ error: error.message || 'Internal server error during ML email analysis.' });
  }
};

app.post('/api/analyze-email', classifyEmailHandler);
app.post('/api/v1/emails/classify', classifyEmailHandler);

// POST /api/analyze-url & /api/v1/urls/inspect: Deep URL & Link Phishing Risk Inspection
const inspectUrlHandler: express.RequestHandler = async (req, res) => {
  try {
    const { url = '' } = req.body || {};
    if (!url || !String(url).trim()) {
      return res.status(400).json({ error: 'Please provide a URL or link to inspect.' });
    }
    const result = inspectUrlRisk(String(url));
    return res.json(result);
  } catch (error: any) {
    console.error('Error in /api/analyze-url:', error);
    return res.status(500).json({ error: error.message || 'Failed to inspect URL.' });
  }
};

app.post('/api/analyze-url', inspectUrlHandler);
app.post('/api/v1/urls/inspect', inspectUrlHandler);

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.join(__dirname, 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Email Shield ML Security Server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer();
