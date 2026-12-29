// Validate the actual assembly, including low-level policies emitted by CDK.
const assert = require('node:assert/strict');
const template = require('./cdk.out/MigrationBuddyLab.template.json');
const {Resources, Parameters, Mappings, Outputs} = template;
const resources = type => Object.values(Resources).filter(r => r.Type === type).map(r => r.Properties);
const one = type => {
  const list = resources(type);
  assert.equal(list.length, 1, type);
  return list[0];
};
for (const type of ['Host','Instance','NatGateway','EIP','SecurityGroupIngress','Fleet','LaunchTemplate']) {
  assert.equal(resources('AWS::EC2::'+type).length, 0, type);
}
assert.equal(Parameters.HostModel.Default, 'mac2');
assert.deepEqual(Parameters.HostModel.AllowedValues, ['mac2', 'mac2-m2', 'mac-m4', 'mac2-m2pro', 'mac-m4pro']);
assert.equal(Mappings.ModelBudget.mac2.Usd, 20);
assert.equal(Mappings.ModelBudget['mac2-m2'].Usd, 25);
assert.equal(Mappings.ModelBudget['mac-m4'].Usd, 35);
assert.ok(Outputs.HostModelName && Outputs.InstanceType);
assert.ok(!one('AWS::EC2::SecurityGroup').SecurityGroupIngress?.length);
const clock = one('AWS::Scheduler::Schedule');
assert.equal(clock.ScheduleExpression,'rate(1 minute)');
assert.equal(clock.FlexibleTimeWindow.Mode,'OFF');
assert.equal(clock.State,'ENABLED');
assert.equal(resources('AWS::CloudWatch::Alarm').length,2);
const budget = one('AWS::Budgets::Budget').Budget;
assert.ok(budget.BudgetLimit.Amount['Fn::FindInMap']);
assert.equal(budget.CostFilters.UsageType.length, 2);
const bucket = one('AWS::S3::Bucket');
assert.ok(bucket.BucketEncryption);
assert.equal(Object.values(bucket.PublicAccessBlockConfiguration).filter(Boolean).length,4);
const statements = resources('AWS::IAM::Policy').flatMap(policy => policy.PolicyDocument.Statement);
for (const action of ['ec2:TerminateInstances','ec2:ReleaseHosts']) {
  const rules = statements.filter(s => [s.Action].flat().includes(action));
  assert.equal(rules.length, 1);
  assert.ok(rules[0].Condition.StringEquals['ec2:ResourceTag/MigrationBuddyRun']);
  assert.notEqual(rules[0].Resource,'*');
}
assert.ok(!JSON.stringify(statements).match(/AllocateHosts|RunInstances|DeleteVolume/));
const watchdog = resources('AWS::Lambda::Function').find(f => f.Handler === 'watchdog.handler');
assert.ok(watchdog);
assert.ok(watchdog.Environment.Variables.INSTANCE_TYPE);
console.log('Template checks passed. Default model mac2; no host, instance, paid NAT gateway, or inbound rule.');
