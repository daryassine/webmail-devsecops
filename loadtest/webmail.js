// k6 load test: simulates users opening Roundcube, logging in and reading their inbox.
// Run:  k6 run loadtest/webmail.js
import http from 'k6/http';
import { check, sleep } from 'k6';

const BASE_URL = __ENV.BASE_URL || 'http://localhost:8080';

export const options = {
  // Ramp up -> hold -> peak -> ramp down (about 7 minutes in total)
  stages: [
    { duration: '1m', target: 10 },
    { duration: '3m', target: 20 },
    { duration: '2m', target: 30 },
    { duration: '1m', target: 0 },
  ],
  // Pass/fail criteria for the test
  thresholds: {
    http_req_failed: ['rate<0.05'],      // fewer than 5% failed requests
    http_req_duration: ['p(95)<2000'],   // 95% of requests faster than 2 s
  },
};

export default function () {
  // Each iteration is a fresh visit: forget the previous session
  http.cookieJar().clear(BASE_URL);

  // 1. Open the login page and read its CSRF token
  const loginPage = http.get(`${BASE_URL}/`);
  check(loginPage, { 'login page is 200': (r) => r.status === 200 });
  const token = loginPage.html().find('input[name="_token"]').attr('value');

  // 2. Log in (each virtual user has its own test mailbox)
  const login = http.post(`${BASE_URL}/?_task=login`, {
    _token: token,
    _task: 'login',
    _action: 'login',
    _timezone: 'Africa/Tunis',
    _url: '',
    _user: `user${__VU}@example.com`,
    _pass: 'test',
  });
  check(login, { 'logged in': (r) => r.status === 200 && r.url.includes('_task=mail') });
  sleep(1);

  // 3. Open the inbox, like a real user
  const inbox = http.get(`${BASE_URL}/?_task=mail&_mbox=INBOX`);
  check(inbox, { 'inbox is 200': (r) => r.status === 200 });
  sleep(2);
}