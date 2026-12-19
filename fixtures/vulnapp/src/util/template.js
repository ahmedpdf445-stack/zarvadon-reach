import ejs from 'ejs';
import path from 'node:path';

export async function renderInvoice(invoice) {
  return ejs.render('<h1>Invoice <%= id %></h1><p>Total: <%= total %></p>', invoice);
}
