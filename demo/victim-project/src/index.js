// invoice-tool: reads "date,hours,rate" rows and prints an invoice total.
const fs = require("fs");
const [file, , client = "Client"] = process.argv.slice(2);
const rows = fs.readFileSync(file, "utf8").trim().split(/\r?\n/).slice(1);
const total = rows.reduce((sum, r) => { const [, h, rate] = r.split(","); return sum + Number(h) * Number(rate); }, 0);
console.log(`Invoice for ${client}: ${total.toFixed(2)} EUR`);
