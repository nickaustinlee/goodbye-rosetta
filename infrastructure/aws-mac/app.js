// Only the safety and reporting infrastructure. No EC2 host or instance.
const cdk = require('aws-cdk-lib');
const {aws_ec2: ec2, aws_iam: iam, aws_lambda: lambda, aws_s3: s3,
  aws_sns: sns, aws_cloudwatch: cw, aws_scheduler: scheduler} = cdk;
const app = new cdk.App();
const stack = new cdk.Stack(app, 'MigrationBuddyLab', {terminationProtection: true});
const param = (name, props) => new cdk.CfnParameter(stack, name, props).valueAsString;
const zone = param('Zone', {type: 'AWS::EC2::AvailabilityZone::Name'});
const email = param('NotificationEmail', {type: 'String'});
const model = param('HostModel', {
  type: 'String',
  default: 'mac2',
  allowedValues: ['mac2', 'mac2-m2', 'mac-m4', 'mac2-m2pro', 'mac-m4pro'],
  description: 'EC2 Mac Dedicated Host family (default: mac2 / Apple M1)',
});
const instanceType = cdk.Fn.join('', [model, '.metal']);
const modelBudget = new cdk.CfnMapping(stack, 'ModelBudget', {
  mapping: {
    'mac2': {Usd: 20},
    'mac2-m2': {Usd: 25},
    'mac-m4': {Usd: 35},
    'mac2-m2pro': {Usd: 42},
    'mac-m4pro': {Usd: 50},
  },
});
const run = cdk.Fn.select(2, cdk.Fn.split('/', stack.stackId));
const vpc = new ec2.Vpc(stack, 'IsolatedLabNetwork', {
  availabilityZones: [zone], natGateways: 0,
  subnetConfiguration: [{name: 'Outbound', subnetType: ec2.SubnetType.PUBLIC}]
});
const sg = new ec2.SecurityGroup(stack, 'NoInbound', {vpc, allowAllOutbound: true});
const bucket = new s3.Bucket(stack, 'Reports', {
  blockPublicAccess: s3.BlockPublicAccess.BLOCK_ALL, enforceSSL: true,
  encryption: s3.BucketEncryption.S3_MANAGED, versioned: true,
  removalPolicy: cdk.RemovalPolicy.DESTROY, autoDeleteObjects: true,
  lifecycleRules: [
    {prefix: 'results/', expiration: cdk.Duration.days(14)},
    {noncurrentVersionExpiration: cdk.Duration.days(1), abortIncompleteMultipartUploadAfter: cdk.Duration.days(1)}
  ]
});
const topic = new sns.Topic(stack, 'Notifications');
new sns.CfnSubscription(stack, 'Email', {protocol: 'email', endpoint: email, topicArn: topic.topicArn});
// Secondary cost signal. This monthly alert covers all host charges for the
// selected Mac family in these two regions. It never controls termination.
new cdk.aws_budgets.CfnBudget(stack,'HostBudget',{
  budget: {budgetName:cdk.Fn.join('', ['MigrationBuddy-', run]), budgetType:'COST',
    timeUnit:'MONTHLY', budgetLimit:{amount:cdk.Token.asNumber(modelBudget.findInMap(model, 'Usd')),unit:'USD'},
    costFilters:{UsageType:[
      cdk.Fn.join('', ['HostUsage:', model]),
      cdk.Fn.join('', ['USW2-HostUsage:', model]),
    ]}},
  notificationsWithSubscribers:[{
    notification:{comparisonOperator:'GREATER_THAN',notificationType:'ACTUAL',
      threshold:100,thresholdType:'PERCENTAGE'},
    subscribers:[{subscriptionType:'EMAIL',address:email}]
  }]
});
const role = new iam.Role(stack, 'MacRole', {
  assumedBy: new iam.ServicePrincipal('ec2.amazonaws.com'),
  managedPolicies: [iam.ManagedPolicy.fromAwsManagedPolicyName('AmazonSSMManagedInstanceCore')]
});
// This disposable test guest has no need for account Parameter Store data.
role.addToPrincipalPolicy(new iam.PolicyStatement({effect:iam.Effect.DENY,
  actions:['ssm:GetParameter*'],resources:['*']}));
const profile = new iam.CfnInstanceProfile(stack, 'Profile', {roles: [role.roleName]});
role.addToPrincipalPolicy(new iam.PolicyStatement({actions:['s3:GetObject'],resources:[bucket.arnForObjects('input/*')]}));
role.addToPrincipalPolicy(new iam.PolicyStatement({actions:['s3:PutObject'],resources:[bucket.arnForObjects('results/*')]}));
const guard = new lambda.Function(stack, 'Watchdog', {
  code: lambda.Code.fromAsset('guard', {exclude:['__pycache__', '*.pyc']}),
  handler:'watchdog.handler', runtime:lambda.Runtime.PYTHON_3_13, timeout:cdk.Duration.seconds(45),
  environment:{RUN_ID:run, BUCKET:bucket.bucketName, TOPIC:topic.topicArn, ZONE:zone, INSTANCE_TYPE:instanceType},
  logGroup: new cdk.aws_logs.LogGroup(stack, 'WatchdogLogs', {
    retention: cdk.aws_logs.RetentionDays.TWO_WEEKS, removalPolicy:cdk.RemovalPolicy.DESTROY})
});
topic.grantPublish(guard);
guard.addToRolePolicy(new iam.PolicyStatement({actions:['s3:GetObject','s3:PutObject'],
  resources:[bucket.arnForObjects('guard/*')]}));
guard.addToRolePolicy(new iam.PolicyStatement({actions:['s3:ListBucket'],resources:[bucket.bucketArn]}));
guard.addToRolePolicy(new iam.PolicyStatement({actions:['ec2:DescribeHosts','ec2:DescribeInstances',
  'ec2:DescribeVolumes','ec2:DescribeSnapshots','ec2:DescribeAddresses','ec2:DescribeNetworkInterfaces'], resources:['*']}));
for (const [action,resource] of [['TerminateInstances','instance'],['ReleaseHosts','dedicated-host']]) {
  guard.addToRolePolicy(new iam.PolicyStatement({actions:['ec2:'+action],
    resources:[stack.formatArn({service:'ec2',resource,resourceName:'*',arnFormat:cdk.ArnFormat.SLASH_RESOURCE_NAME})],
    conditions:{StringEquals:{'ec2:ResourceTag/MigrationBuddyRun':run}}}));
}
const clock = new iam.Role(stack,'SchedulerRole',{assumedBy:new iam.ServicePrincipal('scheduler.amazonaws.com')});
guard.grantInvoke(clock);
const timer = new scheduler.CfnSchedule(stack,'EveryMinute',{
  scheduleExpression:'rate(1 minute)',flexibleTimeWindow:{mode:'OFF'},state:'ENABLED',
  target:{arn:guard.functionArn, roleArn:clock.roleArn, input:'{"tick":true}',
    retryPolicy:{maximumRetryAttempts:2,maximumEventAgeInSeconds:120}}
});
for (const [name,metric,comparisonOperator,treatMissingData] of [
  ['Errors',guard.metricErrors(),cw.ComparisonOperator.GREATER_THAN_OR_EQUAL_TO_THRESHOLD,cw.TreatMissingData.NOT_BREACHING],
  ['NoHeartbeat',guard.metricInvocations(),cw.ComparisonOperator.LESS_THAN_THRESHOLD,cw.TreatMissingData.BREACHING]
]) {
  const alarm = new cw.Alarm(stack,name,{metric:metric.with({period:cdk.Duration.minutes(5),statistic:'Sum'}),
    threshold:1,evaluationPeriods:1,comparisonOperator,treatMissingData});
  alarm.addAlarmAction(new cdk.aws_cloudwatch_actions.SnsAction(topic));
}
for (const [name,value] of Object.entries({RunId:run, HostModelName:model, InstanceType:instanceType,
  ZoneName:zone, Subnet:vpc.publicSubnets[0].subnetId, Group:sg.securityGroupId,
  ProfileName:profile.ref, Bucket:bucket.bucketName, Topic:topic.topicArn,
  Timer:timer.ref, WatchdogArn:guard.functionArn})) {
  new cdk.CfnOutput(stack,name,{value});
}
app.synth();
