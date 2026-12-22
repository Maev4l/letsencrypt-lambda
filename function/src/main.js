import acme from 'acme-client';
import dayjs from 'dayjs';

import { getLogger } from './logger';
import { loadDomains } from './config';
import { importCertificate, findCertificate, getCertificate } from './acm';
import { loadAccountKey } from './ssm';
import { saveFullCertificate } from './s3';
import { createRoute53AcmeRecords } from './route53';
import { createChallengeRecorder } from './challenge';
import { notify } from './sns';
import { invokeRenewal } from './lambda';
import { truncate, code, buildAlert, selectDispatchTargets, buildFailureMessage } from './format';
import { bridgeGenYChain } from './genYBridge';

const logger = getLogger('handler');

const {
  DIRECTORY: defaultDirectory,
  ACME_EMAIL: acmeEmail,
} = process.env;

// Returns the Let's Encrypt directory URL based on environment
const getDirectoryUrl = (directory) =>
  directory === 'production'
    ? acme.directory.letsencrypt.production
    : acme.directory.letsencrypt.staging;

const buildMessage = (commonName, directory, result) => {
  switch (result.status) {
    case 'renewed':
      return buildAlert(commonName, directory, 'renewed');
    case 'skipped':
      return buildAlert(
        commonName,
        directory,
        `no renewal needed — expires in ${result.daysRemaining} day(s)`,
      );
    case 'failed':
      // Fence the error: it is arbitrary text now rendered as Markdown.
      return buildAlert(commonName, directory, `renewal FAILED — ${code(truncate(result.error))}`);
    default:
      return buildAlert(commonName, directory, 'unknown status');
  }
};

const renewSingleDomain = async (domain, accountKey, directory, force) => {
  const {
    common_name: commonName,
    alternative_names: alternativeNames = [],
    hosted_zone_id: hostedZoneId,
    acm_regions: acmRegions,
    pem_storage_regions: pemStorageRegions = [],
  } = domain;
  const [primaryRegion] = acmRegions;

  const existing = await findCertificate(commonName, primaryRegion);
  let needRenew = false;
  let daysRemaining = null;
  if (!existing) {
    needRenew = true;
  } else {
    daysRemaining = dayjs(existing.NotAfter).diff(dayjs(), 'day');
    if (daysRemaining >= 0) {
      logger.info(`Existing certificate for '${commonName}' will expire in ${daysRemaining} day(s).`);
    } else {
      logger.info(`Existing certificate for '${commonName}' expired since ${Math.abs(daysRemaining)} day(s).`);
    }
    // Scheduler runs weekly (rate(7 days), see infrastructure/lambda.tf).
    // We renew when < 30 days remain, giving ~3 weeks of retry budget if a
    // single run fails.
    if (daysRemaining < 30) needRenew = true;
  }

  if (!needRenew && !force) {
    return { status: 'skipped', daysRemaining };
  }

  // Copy the names: createCsr() adds the common name to the array it receives, which would
  // otherwise alter the domain config.
  const [privateKey, csr] = await acme.crypto.createCsr({
    commonName,
    altNames: [...alternativeNames],
  });
  logger.info(`CSR generated for '${[commonName, ...alternativeNames].join("', '")}'.`);

  const client = new acme.Client({
    directoryUrl: getDirectoryUrl(directory),
    accountKey,
    backoffAttempts: 20,
  });

  const recordChallenge = createChallengeRecorder((name, values) =>
    createRoute53AcmeRecords(hostedZoneId, name, values),
  );

  const fullCertificate = await client.auto({
    csr,
    email: acmeEmail,
    termsOfServiceAgreed: true,
    challengePriority: ['dns-01'],
    challengeCreateFn: async (authz, _challenge, keyAuthorization) => {
      // authz.identifier.value is the actual DNS name to challenge — works for
      // both wildcards (LE strips '*.') and non-wildcard certs.
      await recordChallenge(authz.identifier.value, keyAuthorization);
    },
  });
  logger.info(`Account url for '${commonName}': ${client.getAccountUrl()}`);

  // Append the ISRG Root X1 cross-sign when the chain ends at the new Gen-Y root, so both
  // the stored PEM and the ACM import are trusted by stores that lack ISRG Root YR.
  const bridgedCertificate = bridgeGenYChain(fullCertificate);

  if (pemStorageRegions.length > 0) {
    await Promise.all(
      pemStorageRegions.map((r) =>
        saveFullCertificate(commonName, r, bridgedCertificate, privateKey),
      ),
    );
  }

  await importCertificate(privateKey, bridgedCertificate, commonName, directory, acmRegions);

  return { status: 'renewed' };
};

export const renewCertificates = async (event = {}) => {
  const { directory = defaultDirectory, force, common_name: commonNameFilter } = event;

  logger.info(
    `Certificate renewal (force: ${force ? 'yes' : 'no'}) (directory: '${directory}')${
      commonNameFilter ? ` (filter: '${commonNameFilter}')` : ''
    } started ...`,
  );

  const allDomains = loadDomains();
  const filtered = selectDispatchTargets(allDomains, commonNameFilter);

  const accountKey = await loadAccountKey();
  const results = [];

  for (const domain of filtered) {
    let result;
    try {
      result = await renewSingleDomain(domain, accountKey, directory, force);
    } catch (e) {
      logger.error(`Renewal failed for ${domain.common_name}: ${e.message}`);
      result = { status: 'failed', error: e.message };
    }

    try {
      await notify(buildMessage(domain.common_name, directory, result));
    } catch (e) {
      // SNS publish failure does NOT escalate — we don't want a Slack outage to
      // mask a successful renewal. Logged only.
      logger.error(`SNS publish failed for ${domain.common_name}: ${e.message}`);
    }

    results.push({ domain: domain.common_name, ...result });
  }

  const failed = results.filter((r) => r.status === 'failed');
  if (failed.length > 0) {
    throw new Error(
      `Renewal failed for ${failed.length}/${results.length} domain(s): ` +
        failed.map((f) => `${f.domain} (${f.error})`).join('; '),
    );
  }

  logger.info(`Certificate renewal completed (${results.length} domain(s)).`);
  return { statusCode: 200, results };
};

// Scheduler entry point. Reads the domain config and fans out one async invoke
// of the renew worker per domain, so each certificate gets its own full timeout
// and retry budget instead of sharing one sequential, timeout-prone invocation.
export const dispatchRenewals = async (event = {}) => {
  const { directory, force, common_name: commonNameFilter } = event;

  const allDomains = loadDomains();
  const targets = selectDispatchTargets(allDomains, commonNameFilter);

  logger.info(
    `Dispatching renewals for ${targets.length} domain(s)${
      commonNameFilter ? ` (filter: '${commonNameFilter}')` : ''
    }${force ? ' (force)' : ''}.`,
  );

  const dispatched = targets.map((d) => d.common_name);
  // Fire all invocations in parallel; each is fire-and-forget ('Event').
  await Promise.all(dispatched.map((commonName) => invokeRenewal(commonName, directory, force)));

  logger.info(`Dispatched ${dispatched.length} renewal invocation(s).`);
  return { statusCode: 200, dispatched };
};

// Async OnFailure destination for renew-certificates. Runs only after Lambda's
// async auto-retries are exhausted — including timeout/OOM crashes that kill the
// renew handler before it can send its own SNS alert — so hard failures still
// reach Slack with the offending domain identified. Receives Lambda's invocation
// record, not the original event.
export const handleRenewalFailure = async (record) => {
  const message = buildFailureMessage(record);
  logger.error(message);
  // Unlike renewCertificates, we let notify failures propagate — this handler IS
  // the last-resort alerter, so a SNS error here should surface as a Lambda
  // execution failure (CloudWatch Errors metric) rather than being silently lost.
  await notify(message);
  return { statusCode: 200 };
};

export const revokeCertificate = async (event) => {
  const { arn, ...rest } = event;

  if (!arn) {
    logger.info(`No ARN was specified.`);
    return { statusCode: 400, message: 'No ARN was specified' };
  }

  logger.info(`Revoking certificate (arn: ${arn})`);

  const accountKey = await loadAccountKey();

  const result = await getCertificate(arn);
  if (!result) {
    const message = `Certificate with ARN ${arn} does not exist.`;
    logger.error(message);
    return { statusCode: 404, message };
  }

  const { certificate, ...other } = result;
  const { directory } = { ...other, ...rest };

  logger.info(`Directory: ${directory}`);

  const client = new acme.Client({
    directoryUrl: getDirectoryUrl(directory),
    accountKey,
  });

  await client.createAccount({
    email: acmeEmail,
    termsOfServiceAgreed: true,
  });

  const accountUrl = client.getAccountUrl();
  logger.info(`Account url: ${accountUrl}`);

  const revokation = await client.revokeCertificate(certificate);
  logger.info(
    `Revoked (certificate: ${arn} - directory: ${directory}): ${JSON.stringify(revokation)}.`,
  );

  return { statusCode: 200, message: `Certificate ${arn} revoked successfully` };
};
