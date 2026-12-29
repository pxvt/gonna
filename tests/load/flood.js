// k6 run -e HOST=https://host1.lab.local:8443 flood.js
// Unauthenticated flood: the Host must shed (503 LOAD_SHED) and stay up.
import http from 'k6/http';
import { check } from 'k6';

export const options = {
  scenarios: { flood: { executor: 'constant-arrival-rate', rate: 500, timeUnit: '1s', duration: '30s', preAllocatedVUs: 200 } },
  insecureSkipTLSVerify: false,
};

http.setResponseCallback(http.expectedStatuses(401, 503));

export default function () {
  const r = http.get(`${__ENV.HOST}/api/shipment`);
  check(r, { 'rejected or shed': (x) => x.status === 401 || x.status === 503 });
}
