const assert = require('assert');
const plugin = require('/opt/cloudsploit/plugins/aws/kms/kmsDefaultKeyUsage');

assert(!plugin.apis.some(api => api.startsWith('ElasticTranscoder:')));

const region = 'us-east-1';
const keyId = '00000000-0000-0000-0000-000000000001';
const keyArn = `arn:aws:kms:${region}:123456789012:key/${keyId}`;
const cases = [
    { name: 'EBS default key', service: 'EBS', defaultKey: true, status: 2 },
    { name: 'RDS default key', service: 'RDS', defaultKey: true, status: 2 },
    { name: 'S3 default key', service: 'S3', defaultKey: true, status: 2 },
    { name: 'EBS customer managed key', service: 'EBS', defaultKey: false, status: 0 }
];

async function main() {
    for (const testCase of cases) {
        const cache = {
            kms: {
                listKeys: { [region]: { data: [{ KeyId: keyId }] } },
                listAliases: { [region]: { data: [{ TargetKeyId: keyId, AliasName: 'alias/aws/test' }] } },
                describeKey: { [region]: { [keyId]: { data: { KeyMetadata: {
                    KeyId: keyId,
                    Description: testCase.defaultKey ? 'Default master key for test' : 'Application key'
                } } } } }
            },
            sts: { getCallerIdentity: { [region]: { data: '123456789012' } } }
        };
        Object.defineProperty(cache, 'elastictranscoder', {
            get() { throw new Error('Elastic Transcoder must not be accessed'); }
        });
        if (testCase.service === 'EBS') {
            cache.ec2 = { describeVolumes: { [region]: { data: [{ VolumeId: 'vol-test', KmsKeyId: keyArn }] } } };
        } else if (testCase.service === 'RDS') {
            cache.rds = { describeDBInstances: { [region]: { data: [{
                DBInstanceArn: `arn:aws:rds:${region}:123456789012:db:test`,
                StorageEncrypted: true, KmsKeyId: keyArn
            }] } } };
        } else {
            cache.s3 = {
                listBuckets: { [region]: { data: [{ Name: 'test-bucket' }] } },
                getBucketEncryption: { [region]: { 'test-bucket': { data: {
                    ServerSideEncryptionConfiguration: { Rules: [{
                        ApplyServerSideEncryptionByDefault: { KMSMasterKeyID: keyArn }
                    }] }
                } } } }
            };
        }
        const results = await new Promise((resolve, reject) => {
            plugin.run(cache, {}, (err, results) => err ? reject(err) : resolve(results));
        });
        const regionalResults = results.filter(result => result.region === region);
        assert(regionalResults.length > 0, testCase.name);
        assert(regionalResults.every(result => result.status === testCase.status), testCase.name);
        if (testCase.defaultKey) {
            assert(regionalResults.some(result => result.message.includes(`in use with: ${testCase.service}`)), testCase.name);
        }
        console.log(`PASS: ${testCase.name}`);
    }
}

main().catch(err => {
    console.error(err);
    process.exitCode = 1;
});
