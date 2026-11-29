const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { after, test } = require("node:test");

const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), "nearby-api-"));
process.env.NODE_ENV = "test";
process.env.DB_PATH = path.join(dataDir, "test.sqlite");
process.env.JWT_SECRET = crypto.randomBytes(48).toString("hex");
process.env.OTP_DEV_MODE = "true";
for (const name of [
  "RESEND_API_KEY", "RESEND_FROM", "SMTP_HOST", "SMTP_FROM", "SMTP_USER", "SMTP_PASSWORD",
  "TWILIO_ACCOUNT_SID", "TWILIO_AUTH_TOKEN", "TWILIO_FROM_NUMBER"
]) process.env[name] = "";

const app = require("../src/server");
const db = require("../src/db");
const server = app.listen(0);

after(() => {
  server.close();
  db.close();
  fs.rmSync(dataDir, { recursive: true, force: true });
});

async function request(pathname, { method = "GET", body, cookie } = {}) {
  const response = await fetch(`http://127.0.0.1:${server.address().port}${pathname}`, {
    method,
    headers: {
      ...(body ? { "content-type": "application/json" } : {}),
      ...(cookie ? { cookie } : {})
    },
    body: body ? JSON.stringify(body) : undefined
  });
  const result = response.status === 204 ? null : await response.json();
  const setCookie = response.headers.get("set-cookie");
  return { response, result, cookie: setCookie ? setCookie.split(";")[0] : cookie };
}

async function withResendMock(status, run) {
  const originalFetch = global.fetch;
  const originalEnv = {
    RESEND_API_KEY: process.env.RESEND_API_KEY,
    RESEND_FROM: process.env.RESEND_FROM,
    OTP_DEV_MODE: process.env.OTP_DEV_MODE
  };
  let capturedRequest;
  process.env.RESEND_API_KEY = "re_test_resend_key";
  process.env.RESEND_FROM = "Nearby <no-reply@example.com>";
  process.env.OTP_DEV_MODE = "false";
  global.fetch = async (input, init) => {
    if (String(input) !== "https://api.resend.com/emails") return originalFetch(input, init);
    capturedRequest = { url: String(input), init };
    return new Response(JSON.stringify({ id: "test-email-id" }), { status });
  };

  try {
    await run(() => capturedRequest);
  } finally {
    global.fetch = originalFetch;
    for (const [key, value] of Object.entries(originalEnv)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}

test("owner, worker, marketplace, sales, and customer OTP use persistent API data", async () => {
  const health = await request("/api/health");
  assert.equal(health.response.status, 200);

  const registered = await request("/api/auth/owner/register", {
    method: "POST",
    body: {
      name: "Test Owner",
      email: "owner@example.com",
      password: "owner-password-2026",
      shop: {
        id: "TEST-SHOP-1",
        loginCode: "shop-code-1234",
        name: "Test Grocery",
        category: "Grocery",
        address: "10 Test Street",
        mapUrl: "https://maps.google.com/?q=test",
        phone: "9876543210"
      }
    }
  });
  assert.equal(registered.response.status, 201);
  const ownerCookie = registered.cookie;
  assert.ok(ownerCookie);

  const unauthorized = await request("/api/owner/dashboard");
  assert.equal(unauthorized.response.status, 401);

  const secondShop = await request("/api/auth/owner/register", {
    method: "POST",
    cookie: ownerCookie,
    body: {
      name: "Test Owner",
      email: "owner@example.com",
      password: "owner-password-2026",
      shop: {
        id: "TEST-SHOP-2",
        loginCode: "shop-code-5678",
        name: "Second Grocery",
        category: "Grocery",
        address: "12 Test Street"
      }
    }
  });
  assert.equal(secondShop.response.status, 201);
  assert.equal(secondShop.result.user.id, registered.result.user.id);
  const ownerShopCookie = secondShop.cookie;

  const addedProduct = await request("/api/owner/products", {
    method: "POST",
    cookie: ownerShopCookie,
    body: { category: "Rice", name: "Basmati Rice", price: 120, offer: 10, maxDiscount: 5 }
  });
  assert.equal(addedProduct.response.status, 201);
  assert.ok(addedProduct.result.product.id);

  const addedWorker = await request("/api/owner/workers", {
    method: "POST",
    cookie: ownerShopCookie,
    body: { workerId: "WK-TEST-1", name: "Test Worker", phone: "9876543211", role: "Cashier", password: "worker-password-123" }
  });
  assert.equal(addedWorker.response.status, 201);
  assert.equal("password" in addedWorker.result.worker, false);

  const workerLogin = await request("/api/auth/worker/login", {
    method: "POST",
    body: { workerId: "WK-TEST-1", password: "worker-password-123" }
  });
  assert.equal(workerLogin.response.status, 200);
  assert.equal(workerLogin.result.user.role, "Cashier");
  const workerCookie = workerLogin.cookie;

  const forbidden = await request("/api/owner/dashboard", { cookie: workerCookie });
  assert.equal(forbidden.response.status, 403);

  const excessiveDiscount = await request("/api/worker/sales", {
    method: "POST",
    cookie: workerCookie,
    body: { productId: addedProduct.result.product.id, quantity: 1, discount: 6 }
  });
  assert.equal(excessiveDiscount.response.status, 400);

  const sale = await request("/api/worker/sales", {
    method: "POST",
    cookie: workerCookie,
    body: { productId: addedProduct.result.product.id, quantity: 2, discount: 5 }
  });
  assert.equal(sale.response.status, 201);
  assert.equal(sale.result.sale.finalPrice, 102.6);

  const dashboard = await request("/api/owner/dashboard", { cookie: ownerShopCookie });
  assert.equal(dashboard.response.status, 200);
  assert.equal(dashboard.result.shop.products[0].name, "Basmati Rice");
  assert.equal(dashboard.result.sales[0].workerName, "Test Worker");

  const search = await request("/api/shops?q=basmati&type=Grocery");
  assert.equal(search.response.status, 200);
  assert.equal(search.result.shops.length, 1);
  assert.equal(search.result.shops[0].id, "TEST-SHOP-2");

  const codes = [];
  const originalInfo = console.info;
  console.info = message => {
    const match = String(message).match(/: (\d{6})$/);
    if (match) codes.push(match[1]);
  };
  try {
    const requested = await request("/api/auth/customer/request-otp", {
      method: "POST",
      body: { contact: "customer@example.com" }
    });
    assert.equal(requested.response.status, 200);
    assert.equal("code" in requested.result, false);
  } finally {
    console.info = originalInfo;
  }
  assert.equal(codes.length, 1);

  const customerLogin = await request("/api/auth/customer/verify-otp", {
    method: "POST",
    body: { contact: "customer@example.com", code: codes[0] }
  });
  assert.equal(customerLogin.response.status, 200);
  assert.equal(customerLogin.result.user.contact, "customer@example.com");

  const logout = await request("/api/auth/logout", { method: "POST", cookie: customerLogin.cookie });
  assert.equal(logout.response.status, 204);
  const revokedSession = await request("/api/auth/me", { cookie: customerLogin.cookie });
  assert.equal(revokedSession.response.status, 401);
});

test("customer email OTP is sent through Resend over HTTPS", async () => {
  await withResendMock(201, async getRequest => {
    const sent = await request("/api/auth/customer/request-otp", {
      method: "POST",
      body: { contact: "resend-success@example.com" }
    });
    assert.equal(sent.response.status, 200);

    const resendRequest = getRequest();
    assert.equal(resendRequest.url, "https://api.resend.com/emails");
    assert.equal(resendRequest.init.method, "POST");
    assert.equal(new Headers(resendRequest.init.headers).get("authorization"), "Bearer re_test_resend_key");
    const email = JSON.parse(resendRequest.init.body);
    assert.equal(email.from, "Nearby <no-reply@example.com>");
    assert.deepEqual(email.to, ["resend-success@example.com"]);
    assert.match(email.text, /verification code is \d{6}/);
  });
});

test("customer email OTP reports Resend delivery failures without exposing provider details", async () => {
  await withResendMock(401, async () => {
    const originalError = console.error;
    const loggedErrors = [];
    console.error = (...args) => loggedErrors.push(args.map(String).join(" "));
    try {
      const failed = await request("/api/auth/customer/request-otp", {
        method: "POST",
        body: { contact: "resend-failure@example.com" }
      });
      assert.equal(failed.response.status, 502);
      assert.equal(failed.result.error, "An unexpected server error occurred.");
    } finally {
      console.error = originalError;
    }
    assert.ok(loggedErrors.some(message => message.includes("Resend returned HTTP 401.")));
  });
});

test("customer email login is immediate and does not claim a persistent customer account", async () => {
  db.prepare("INSERT INTO customers (id, contact) VALUES (?, ?)").run("CUSTOMER-EXISTING", "browse.only@example.com");
  const login = await request("/api/auth/customer/email-login", {
    method: "POST",
    body: { email: "Browse.Only@example.com" }
  });
  assert.equal(login.response.status, 200);
  assert.notEqual(login.result.user.id, "CUSTOMER-EXISTING");
  assert.equal(login.result.user.contact, "browse.only@example.com");
  assert.equal(login.result.user.emailVerified, false);
  assert.ok(login.cookie);
  assert.equal(db.prepare("SELECT id FROM customers WHERE contact = ?").get("browse.only@example.com").id, "CUSTOMER-EXISTING");

  const session = await request("/api/auth/me", { cookie: login.cookie });
  assert.equal(session.response.status, 200);
  assert.equal(session.result.user.role, "customer");

  const invalid = await request("/api/auth/customer/email-login", {
    method: "POST",
    body: { email: "not-an-email" }
  });
  assert.equal(invalid.response.status, 400);
});
