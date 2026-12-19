import express from 'express';
import cookieParser from 'cookie-parser';
import _ from 'lodash';
import { renderInvoice } from './util/template.js';
import { checkVersion } from './util/version.js';
import { issueToken } from './routes/auth.js';

const app = express();
app.use(cookieParser());

app.get('/health', (req, res) => {
  res.json({ ok: true, version: checkVersion('1.4.2') });
});

app.get('/invoice/:id', async (req, res) => {
  const invoice = { id: req.params.id, lines: [{ amount: 10 }, { amount: 32.5 }] };
  const total = _.sumBy(invoice.lines, 'amount');
  res.type('html').send(await renderInvoice({ ...invoice, total }));
});

app.post('/token', (req, res) => {
  res.json({ token: issueToken({ sub: 'demo' }) });
});

app.listen(3000, () => console.log('listening on 3000'));
