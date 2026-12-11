# METRAS — Arabic & MENA Threat Intelligence Platform
## Software Requirements Specification — وثيقة مواصفات متطلبات البرمجيات

| البند | القيمة |
|---|---|
| الإصدار المستهدف | 1.0.0 |
| تاريخ الوثيقة | 2026-12-09 |
| مالك المشروع | Yahia Ahmed Awne Bulbul |
| الحالة | مواصفات تنفيذية؛ لم يبدأ التحقق من التنفيذ |
| التقنيات | Next.js / TypeScript، FastAPI / Python، PostgreSQL، Elasticsearch، Redis / Celery، AraBERT، S3-compatible storage، Docker، Kubernetes / Terraform |

> **مرجعية النطاق:** تعتمد الوثيقة على مواصفات METRAS في أبريل 2026 ووثائق Drive الأربع التي استُرجع محتواها. المزايا الأساسية والتوسع المؤسسي مستمدان منها؛ حدود الأداء ومعمارية الخدمات والعقود التفصيلية وسياسات الأمان والاحتفاظ قرارات جديدة مقترحة. لا يُعامل ملخص الإنجاز القديم كإثبات تشغيل أو إتمام. نطاق v1 يتضمن أساس المنصة المؤسسية القابل للنشر، لا كل أفكار خارطة 18 شهراً.

# 1. المقدمة والنطاق

METRAS منصة دفاعية عربية لاكتشاف مؤشرات الاحتيال والهندسة الاجتماعية وتحليل الروابط المريبة وتجميع استخبارات التهديدات الإقليمية وتقييم الالتزام بالضوابط. تقدم نتائج تفسيرية، وليست حكماً قاطعاً على سلامة موقع أو رسالة. تستهدف الأفراد ومحللي الأمن وفرق SOC والمؤسسات في الشرق الأوسط وشمال أفريقيا. يدعم المنتج العربية RTL والإنجليزية، ولهجات الخليج والشام ومصر والمغرب والفصحى، مع التصريح بحدود كل لهجة.

## 1.1 النطاق الإلزامي
- تحليل النصوص العربية فردياً ودفعياً، مؤشرات الاستعجال والخوف والسلطة والطمع والتلاعب بالثقة، تفسير وأدلة ونسخة النموذج.
- تحليل URL وتقييم انتحال أسماء النطاقات والسمعة وDNS وبيانات الشهادات عند توافرها؛ عدم فتح الروابط الخطرة في جهاز المستخدم.
- إدارة IoC (IP/domain/hash/URL/email)، استيراد مصادر مصرح بها، إزالة التكرار، تحقق بشري، البحث والفلاتر والإحصاءات الإقليمية.
- تقييم ذاتي للامتثال NCA/NESA وفق نسخ موثقة من الضوابط، أدلة وتوصيات وتقرير. لا ادعاء شهادة قانونية أو اعتماد حكومي؛ إذا تعذر الحصول على نص موثوق/مرخص للضوابط فلا يُعلن اكتمال هذه الميزة.
- منظمات متعددة، مفاتيح API، حسابات وأدوار، MFA، سجلات تدقيق، webhooks، حصص الاستخدام، لوحة تحكم، تقارير، تعليقات تحسين النموذج، مراقبة وتشغيل.
- فصل الخدمات، بيئة محلية متكاملة، ملفات نشر Kubernetes وTerraform لبيئة مرجعية قابلة للاختبار.

## 1.2 خارج النطاق
جمع بيانات مسروقة أو مراقبة الدارك ويب، محاكاة تصيد تستهدف أشخاصاً حقيقيين، تصنيف أشخاص كجهات إجرامية، مراقبة البريد دون تصريح، بيع بيانات المستخدمين، SIEM connectors التجارية المتعددة، دفع مالي حقيقي دون مزود معتمد، نشر متعدد المناطق، تعهد SLA 99.99%، وإيرادات افتراضية من الخطة التجارية القديمة. هذه ليست شروط قبول v1.0.0؛ تتطلب إصداراً لاحقاً وقرارات منفصلة. لا يُضاف أي محتوى خبيث قابل للتشغيل إلى بيانات الاختبار.

# 2. الأدوار وقواعد الأعمال

| الدور | الصلاحيات |
|---|---|
| Public | صفحات التعريف والتسجيل والتحقق؛ لا وصول لنتائج أو بيانات خاصة |
| Org Owner | إعداد المنظمة والأعضاء والحصص والتكاملات والتقارير ضمنها |
| Analyst | إرسال وتحليل ومراجعة نتائج المنظمة وتقاريرها والإبلاغ عن IoC |
| Viewer | قراءة التقارير والنتائج المصرح بها فقط |
| Intel Reviewer | مراجعة مؤشرات مرشحة ونشرها في المجموعة المشتركة ضمن صلاحية مستقلة |
| Platform Admin | إدارة تشغيلية وحالات تعطيل، لا وصول افتراضي لمحتوى رسائل المؤسسات؛ وصول استثنائي مبرر ومدقق |
| API Client | العمليات المسموحة حسب نطاق المفتاح والمنظمة والحصة |

كل مورد خاص يحمل tenant_id؛ يتحقق كل خادم من العضوية والدور ونطاق المورد. المجموعة المشتركة لا تضم نصوص المستخدمين ولا تُنشر البلاغات قبل المراجعة. الحالات: IoC `PENDING→VERIFIED/REJECTED→ARCHIVED`؛ التحليل `QUEUED→RUNNING→SUCCEEDED/PARTIAL/FAILED/CANCELLED`؛ التقييم `DRAFT→IN_PROGRESS→COMPLETED` مع تقرير إصدار ثابت. لا نتيجة آمنة عند فقدان مصدر، ولا يساوي غياب مؤشر ثبوت السلامة. تُحسب الحصة مرة واحدة لكل طلب idempotent مقبول.

# 3. المعمارية والبيانات

## 3.1 الخدمات
- `gateway`: توجيه، TLS، حصة أولية، request ID، حدود الحجم؛ المصادقة والصلاحيات تتحقق في الخدمات أيضاً.
- `identity`: مستخدمون، منظمات، عضويات، جلسات JWT/refresh، MFA TOTP، مفاتيح API، OAuth2/OIDC عبر موفر محدد واختبار محلي.
- `analysis`: استقبال التحليل والتحقق والتنسيق، outbox، نتائج غير قابلة للتعديل، حفظ حالة الوظائف.
- `ml-worker`: inference غير متصل بالإنترنت أثناء التشغيل، preprocessing ومؤشرات نفسية وتفسير، registry ونموذج versioned.
- `url-intel`: تحليل محلي للنطاق والـ IDNA وPublic Suffix، adapter للبيانات الخارجية المصرح بها. شبكة الخروج منفصلة، رفض العناوين الخاصة والمحلية، لا تنفيذ JS ولا جلب صفحة عشوائية مباشرة؛ DNS/reputation عبر adapters محدودة.
- `threat-intel`: تغذية IoC، تطبيع وdedup وprovenance، مراجعة، بحث Elasticsearch قابل لإعادة الفهرسة من PostgreSQL.
- `compliance`: كتالوج ضوابط بإصدارات، تقييمات، إجابات، تقارير وأدلة خاصة.
- `reporting/integrations`: الإحصاءات والتقارير، webhooks بتوقيع HMAC، إدارة حصص وخطط غير مالية، retry وdead-letter.
- `frontend`: Next.js؛ واجهات عربية RTL/EN مع نمط responsive، صفحات حسب الدور.

تملك كل خدمة schema/role منفصلاً في PostgreSQL محلياً، ولا تجري كتابة مباشرة في جداول خدمة أخرى. الاتصال عبر API داخلي أو أحداث موثقة؛ transactional outbox مع consumer idempotency. Redis ليس مصدر الحقيقة؛ Elasticsearch مشتق؛ object storage خاص؛ لا تعتمد API على نتيجة cache من tenant مختلف.

## 3.2 نموذج البيانات
| المجموعة | الجداول والحقول الأساسية |
|---|---|
| Identity | organizations(id,slug,status,region,plan_id)؛ users(id,email,password_hash,status)؛ memberships(org_id,user_id,role)؛ sessions(token_hash,expires_at,revoked_at,family_id)؛ mfa_credentials؛ invitations؛ api_keys(prefix,key_hash,scopes,expires_at,revoked_at) |
| Analysis | submissions(id,org_id,user_id,kind,status,input_hash,retention_until,idempotency_key,created_at)؛ text_results(model_version,labels,risk_score,confidence,explanations,pattern_scores)؛ url_results(normalized_domain,signals,source_status,score,version)؛ jobs(attempts,next_run,last_error) |
| IoC | iocs(type,normalized_value,scope,region,status,score,first_seen,last_seen)؛ ioc_sources(source_id,external_id,observed_at,license,confidence)؛ observations؛ campaigns؛ reference_domains(official_domain,entity,region,verified_at)؛ review_events |
| Compliance | frameworks(code,version,published_at,source_url,content_hash)؛ controls(framework_id,control_code,question,weight)؛ assessments(org_id,framework_id,state)؛ answers(control_id,status,evidence_id,comment)؛ report_versions؛ evidence_objects |
| Operations | feedback(result_id,org_id,label,consent,status)؛ model_registry(version,artifact_hash,metrics,dataset_version)؛ plans؛ usage_events؛ webhook_endpoints؛ webhook_deliveries؛ audit_events؛ outbox_events |

UUID، timestamps UTC، فهارس `(org_id,created_at)` وunique للعضويات ومفاتيح التكرار، قيود score بين 0 و1، FK محلية، وتطبيع نوع IoC قبل unique. raw inputs خاصة ومشفرة، حذفها بعد 30 يوماً افتراضياً (إعداد المنظمة ضمن حدود سياسة الاحتفاظ)، نتائج مشتقة 90 يوماً، logs تشغيلية 30 يوماً وتدقيق 365 يوماً كأهداف قابلة للتعديل حسب الالتزامات. لا بيانات حقيقية في seed. تدقيق محمي من تعديل التطبيق.

## 3.3 تدفق تحليل النص وML
1. التحقق من UTF-8، 10–5000 حرف، سياق SMS/WhatsApp/email/other، لهجة اختيارية. تطبيع Unicode وحفظ mapping إلى النص الأصلي إذا كان محفوظاً لعرض الدليل؛ عدم حذف إشارة ذات قيمة أمنية.
2. نموذج AraBERT مضبوط على مجموعة بيانات عربية مرخصة وموسومة بأربع فئات متنافية حسب دليل الوسم: legitimate/suspicious/phishing/scam. فصل مجموعات التدريب والتحقق والاختبار حسب عائلة الحملة ومصدرها قبل أي تعلم لمنع التسرب؛ الإبلاغ عن عدم التوازن والاتفاق بين الموسمين.
3. دمج مؤشرات قواعد واضحة مع درجات النموذج بمعادلة versioned محددة في config (الأوزان المبدئية 0.7 model و0.3 rules، تُضبط على validation فقط). score مؤشر خطر 0–1 وليس probability مؤكدة؛ إذا عُرضت احتمالات معايرة يجب قياس معايرتها. مستويات low <0.30، medium <0.60، high <0.85، critical ≥0.85؛ قابلة للمعايرة بإصدار جديد.
4. انخفاض الثقة أو غياب النموذج → PARTIAL/INCONCLUSIVE مع بيان مصادر النقص؛ لا تُختلق إحصاءات أو تفسيرات. التفسير باللغتين يستند إلى إشارات مكتشفة ومواضعها وليس تخميناً. لا تُستخدم جودة اللغة وحدها دليلاً على الاحتيال.
5. model card يتضمن التراخيص والبيانات والنسخة وhash ومقاييس macro-F1 وprecision/recall لكل فئة ونتائج اللهجات وconfusion matrix ومعايرة الثقة والقيود. لا تدريب تلقائي على feedback؛ يتطلب موافقة وتدقيقاً وإصداراً منفصلاً. نموذج غير مقبول لا يُعرض على أنه إنتاجي.

## 3.4 تحليل URL والـ IoC
يُقبل HTTP/HTTPS فقط، حد 2048 حرفاً، رفض userinfo والعناوين المحلية والخاصة لأعمال الشبكة. استخراج registrable domain باستخدام قائمة suffix محدثة ومثبتة، مقارنة IDNA والتماثل Unicode والـ Levenshtein مع قائمة رسمية موثقة. الإشارات: تشابه نطاق، علامات مضللة، طول غير اعتيادي، نتائج DNS، عمر التسجيل عند توافره، الشهادة، سمعة موثوقة، IP، مؤشرات مدرجة. TLS صالح لا يعني موقعاً آمناً. كل مصدر يذكر checked_at، status: available/unavailable/not_applicable وسبب النقص؛ لا تحويل الأخطاء إلى safe. URL الكامل قد يحتوي token؛ تنقيح query قبل التسجيل أو مشاركة سمعة خارجية. أي adapter يتطلب مفاتيح وترخيصاً وقيوداً؛ تستخدم fixture محلية معلّمة للاختبار فقط. لا زيارة مباشرة لمواقع حقيقية مشبوهة. IoC يرفق المصدر والتوقيت والترخيص، وحالة الثقة مستقلة عن مستوى الخطر؛ يقتصر hash على أطوال/خوارزميات معلومة، IP يطبع وفق نوعه، البريد لا يطبع local part تعسفياً. لا ادعاء حملة من مجرد تشابه اسمي.

# 4. واجهات المستخدم وAPI

الشاشات: التسجيل/الدخول/التحقق/MFA، Dashboard، Text Analyzer (مفرد/bulk وحالة)، URL Analyzer، History/Result، Threat Intelligence (فلترة وتفاصيل ومصدر ومراجعة)، Compliance (اختيار إطار وتقييم وأدلة وتقرير)، Members، API Keys، Usage & plans، Webhooks، Feedback، Account، Admin operational view. حالات empty/loading/error/partial، رسائل عربية واضحة، تحذير عدم النقر، لا روابط مشبوهة قابلة للنقر افتراضياً. التقرير يظهر تاريخ البيانات وإصدارات النموذج والضوابط.

Base `/v1`، JSON UTF-8، Bearer أو X-API-Key حسب نطاق العملية؛ مفاتيح لا تسمح بإدارة الهوية. رد `{success,data,request_id}` أو `{success:false,error:{code,message,details},request_id}`. أكواد 400/401/403/404/409/422/429/503؛ 202 للوظائف، 201 للإنشاء، 200 للقراءة، 204 للحذف المنطقي عند انطباقه. limit=20 افتراضياً/100 حد أقصى، pagination ثابتة، UTC. API لا يثق بـ org_id من العميل دون membership؛ يتطلب Idempotency-Key للوظائف والبلاغات؛ إعادة المفتاح بمحتوى مختلف 409.

| المسار | العقد الأساسي |
|---|---|
| POST /auth/register,/login,/refresh,/logout,/verify-email,/password/reset | بيانات الحساب؛ session أو MFA challenge؛ تدوير refresh وإبطال الأسرة عند reuse |
| POST /auth/2fa/enable,/verify,/disable | secret في بدء التسجيل فقط، backup codes مرة واحدة، step-up عند التعديل |
| POST /analyze/text,/analyze/text/bulk | text,language,dialect,context؛ bulk ≤50؛ 202 job_id ونتيجة لكل عنصر |
| POST /analyze/url | url؛ 202 job_id؛ إظهار تطبيع ومصادر ودرجات |
| GET /analyses/{id}, /analyses, /jobs/{id} | النتائج والحالة للمنظمة؛ لا تسرب موارد |
| GET /analyze/url/reputation | cache/reputation by normalized domain؛ unknown ممكن |
| GET/POST /intelligence/iocs؛ GET /intelligence/iocs/search؛ GET /intelligence/threats/recent | type,region,level,query؛ البلاغ يبدأ pending |
| PATCH /intelligence/iocs/{id}/review | reviewer؛ decision,reason,expected_version |
| GET /compliance/frameworks؛ POST /compliance/assessments | framework/version؛ بدء نسخة ثابتة |
| POST /compliance/assessments/{id}/answers؛ GET .../{id}؛ POST .../{id}/generate-report | control, answer, evidence_ref؛ progress/result؛ تقرير versioned |
| GET/PATCH /organizations/{id}؛ GET .../members؛ POST .../members/invite؛ PATCH .../members/{user} | owner؛ منع حذف آخر owner |
| GET/POST .../api-keys؛ DELETE .../api-keys/{key} | scopes,expiry؛ secret يظهر مرة؛ revocation |
| GET /dashboard/overview,/usage,/threats/by-region | نطاق وفترة وقياس واقعي؛ timestamps |
| POST /feedback؛ GET /intelligence/model/performance | consent وlabel؛ model card لا محتوى خاص |
| GET/POST /webhooks؛ PATCH/DELETE /webhooks/{id}؛ GET .../{id}/deliveries | events,url؛ HMAC timestamp,event_id، attempts؛ منع SSRF |
| GET /health/live,/health/ready؛ /metrics داخلياً | جاهزية حقيقية ومراقبة بدون أسرار |

# 5. التشغيل والأمن

هيكل المستودع: `services/{identity,analysis,ml,url_intel,threat_intel,compliance,integrations}/`، `frontend/`، `contracts/openapi/`، `infra/{compose,k8s,terraform}/`، `ml/{datasets_manifest,train,evaluate,model_cards}/`، `tests/{contract,integration,e2e,security}/`، `docs/`. كل خدمة تملك migrations وإعدادات واختبارات؛ عقود versioned؛ Docker Compose يبدأ PostgreSQL/Redis/Elasticsearch/object storage والخدمات والواجهة، health checks ومهاجرات وseed اصطناعي. Kubernetes deployments/services/network policies/secret refs/limits وTerraform لبيئة sandbox واحدة؛ لا مفاتيح سحابية داخل Git.

نموذج التهديدات: IDOR متعدد المستأجرين، credential stuffing، سرقة API key، XSS من النصوص المرفوعة، SSRF من URL/webhook، injection، تسميم بيانات ML/IoC، تلاعب بتقارير الامتثال، تسرب البيانات عبر logging/cache، استنزاف queues، هجمات supply chain. المعالجات: تحقق server-side لكل مورد، Argon2id، MFA، refresh rotation، HMAC webhooks مع منع replay، rate limits على الهوية والمفاتيح والمستأجرين، CSRF عند cookies، TLS، CSP وoutput encoding، prepared statements، egress deny-by-default، timeouts/size limits، عدم تحميل صفحات عشوائية، قيود upload، quarantine وprovenance، سجل تدقيق append-only، backup/restore، SBOM وفحص التبعيات والأسرار. إشعارات داخلية وبريد تحقق/دعوة عبر SMTP sandbox في الاختبار؛ لا إرسال إلى جهات غير موافقة. لا يزعم النظام مطابقة NCA/NESA بمجرد تعبئة استبيان. التقرير يميز self-assessment وunknown وnot applicable، ونتيجة جزئية لا تحسب نجاحاً.

# 6. المتطلبات الوظيفية

كل متطلب إلزامي ضمن الإصدار المحدد، ومعيار القبول ملزم وقابل للاختبار.

| ID | المتطلب | معيار القبول |
|---|---|---|
| FR-01 | إنشاء منظمة وحساب وتحقق بريد | لا موارد قبل تحقق الحساب، owner واحد على الأقل |
| FR-02 | مصادقة MFA TOTP واستعادة آمنة | لا JWT كامل قبل MFA، backup code مرة واحدة |
| FR-03 | دورة session وrefresh وإبطال | reuse يبطل الأسرة واختبار logout ناجح |
| FR-04 | عضويات RBAC وعزل المنظمات | جميع الموارد الخاصة مقيدة بالعضوية والدور |
| FR-05 | إدارة مفاتيح API | hash فقط، سر مرة واحدة، scopes وحصة وإبطال فعلي |
| FR-06 | تحليل نص مفرد | job مكتمل يعيد risk وmodel version وexplanation وأدلة |
| FR-07 | تحليل نص bulk | 1–50، ترتيب IDs محفوظ ونتائج العناصر منفصلة |
| FR-08 | إدارة وظائف التحليل | retry محدود، حالات صحيحة، لا تكرار مع نفس المفتاح |
| FR-09 | النموذج العربي | pipeline reproducible وmodel card وعتبة قبول تقييم مثبتة |
| FR-10 | تفسير المؤشرات النفسية | urgency/fear/authority/greed/trust مع مواضع ودليل |
| FR-11 | تحليل URL محلي | تطبيع IDNA والنطاق وإشارات تشابه قابلة للتفسير |
| FR-12 | إثراء URL دفاعي | adapters موثقة، مصادر غير متاحة تظهر unknown لا safe |
| FR-13 | سمعة URL | عرض المصدر والتاريخ والحالة دون مشاركة query حساس |
| FR-14 | إدارة reference domains | reviewer يوثق المصدر والتاريخ وتراجع النسخ |
| FR-15 | بلاغ IoC | pending، نوع صحيح ومصدر، لا نشر مباشر |
| FR-16 | تغذية IoC | استيراد مرخص، checkpoint، dedup، provenance، DLQ |
| FR-17 | مراجعة IoC | reviewer فقط، reason وسجل وعدم تعديل متزامن صامت |
| FR-18 | بحث وفلاتر IoC | type/region/level/search وpagination دون تسرب |
| FR-19 | ملخص التهديدات | من بيانات موثقة لا حملات مختلقة |
| FR-20 | كتالوج ضوابط NCA/NESA | version/source/hash، تحقق صلاحية المحتوى والترخيص |
| FR-21 | إدارة التقييم | حفظ تدريجي وإجابات مرتبطة بالنسخة وعدم عبور tenant |
| FR-22 | إدارة الأدلة والتقرير | ملفات خاصة، روابط مؤقتة، تقرير immutable version |
| FR-23 | لوحة الإحصاءات | counts صحيحة، فترة ومنظمة واضحة، لا أرقام وهمية |
| FR-24 | سجل التحليل | نتائج وتصفية وحذف وفق السياسة |
| FR-25 | التعليقات | consent منفصل، queue مراجعة، لا تدريب تلقائي |
| FR-26 | مراقبة النموذج | مقاييس موثقة حسب نسخة، لا بيانات مستخدمين خام |
| FR-27 | الحصص والخطط | atomic usage، 429 مع Retry-After، لا دفع حقيقي |
| FR-28 | Webhooks | HMAC، event ID، retry محدود وإدارة DLQ |
| FR-29 | التنبيهات والبريد | دعوة وتحقق وتنبيه داخل المنصة؛ حالة الإرسال موثقة |
| FR-30 | إدارة التدقيق | actor/action/resource/time/result دون محتوى خام |
| FR-31 | إدارة الخصوصية | تصدير/حذف بيانات ضمن صلاحيات، دورة احتفاظ قابلة للاختبار |
| FR-32 | واجهة AR/EN | الرحلة الكاملة من التسجيل للتقرير في اللغتين |
| FR-33 | إدارة التشغيل | readiness ومراقبة وإدارة تعطيل الحسابات المصرح بها |

# 7. المتطلبات غير الوظيفية

الأرقام أدناه أهداف هندسية مقترحة، وليست قياسات فعلية.

| ID | المتطلب | معيار القبول |
|---|---|---|
| NFR-01 | عزل المستأجرين | اختبار كل endpoint بمعرف مورد أجنبي يرفض دون تسرب |
| NFR-02 | المصادقة والأسرار | MFA للمالك والإدارة، كلمات مرور Argon2id، لا مفاتيح خام بالسجلات |
| NFR-03 | SSRF وegress | رفض loopback/private/link-local/metadata وredirect غير مصرح؛ test harness محلي |
| NFR-04 | حماية البيانات | TLS في النشر، تشفير backup/objects، retention قابل للتحقق |
| NFR-05 | المدخلات | حدود payload، prepared queries، output encoding وCSP |
| NFR-06 | الرفع | ≤10MB للأدلة، نوع ومحتوى مسموح وفحص قبل الإتاحة |
| NFR-07 | الاعتمادية | outbox/consumer idempotency؛ إعادة تشغيل worker بلا فقد أو ازدواج |
| NFR-08 | الأداء | على 4 vCPU و16GB و100k IoC: p95 API قراءة ≤500ms عند 20 طلباً/ث؛ تقرير قياس |
| NFR-09 | ML | test set مستقل ≥500 مثال مرخص وموزع؛ macro-F1 ≥0.75 وrecall phishing/scam ≥0.80، والإفصاح عن تفاوت اللهجات؛ عدم النجاح يمنع اعتماد النموذج |
| NFR-10 | زمن التحليل | p95 نص مفرد ≤5s على عتاد CPU مرجعي معلن؛ URL ≤30s مع partial عند timeout |
| NFR-11 | المراقبة | metrics وtrace IDs وتنبيه queue وerror rate دون بيانات حساسة |
| NFR-12 | الاستعادة | RPO≤24h، RTO≤4h في تجربة استعادة منفصلة |
| NFR-13 | إتاحة الواجهة | keyboard/focus وWCAG 2.2 AA كهدف مع اختبار آلي ويدوي للرحلات |
| NFR-14 | سلسلة التوريد | locked deps وSBOM وCI scans؛ لا ثغرة عالية/حرجة غير معالجة أو مقبولة موثقاً بإجراء تعويضي لا يمنع البوابة |
| NFR-15 | التشغيل | compose من checkout نظيف واختبار نشر k8s مرجعي، لا بيانات demo في prod |

# 8. استراتيجية الاختبار والقبول

تُختبر الوحدات المعزولة أولاً، ثم التكامل الحقيقي، ثم رحلة الاستخدام الكاملة في بيئة نظيفة. تُحفظ بيانات الاختبار الاصطناعية في المستودع، وتُشغّل الاختبارات السلبية وحدود الإدخال وأخطاء الموارد.

| ID | الحالة | النتيجة المتوقعة |
|---|---|---|
| TC-01 | تسجيل/تحقق/MFA ثم دخول | الجلسة لا تصدر قبل اكتمال التحقق |
| TC-02 | refresh متزامن ومعاد استخدامه | يرفض reuse ويمنع session مسروقة |
| TC-03 | Analyst يحاول دعوة عضو أو قراءة org آخر | رفض دون كشف وجود المورد |
| TC-04 | API key بإذن read يحاول write | 403؛ بعد الإبطال 401 |
| TC-05 | نص benign اصطناعي ونص احتيال اصطناعي | درجات ومؤشرات مفسرة؛ لا نتيجة حتمية زائفة |
| TC-06 | النص أقل/أكثر من الحد وbulk 51 | 422 بلا إنشاء جزئي غير موثق |
| TC-07 | عامل يتوقف بعد حفظ النتيجة | retry لا ينشئ نتيجة أو حصة ثانية |
| TC-08 | تقييم model على split مستقل | تقرير فعلي يحقق عتبات NFR أو FAIL |
| TC-09 | نطاق IDNA ونطاق مرجعي مشابه | يفسر التشابه دون اعتبار الموقع مجرماً يقيناً |
| TC-10 | URL محلي وredirect نحو شبكة خاصة | رفض egress وإثبات عدم الاتصال |
| TC-11 | adapter offline أو 429 | PARTIAL وsource unavailable |
| TC-12 | feed مكرر وfeed غير مرخص | dedup؛ رفض غير المصرح به |
| TC-13 | بلاغ غير مراجع | لا يظهر في feed المشترك قبل الاعتماد |
| TC-14 | تقييم framework غير مثبت أو تغير الإصدار | رفض/استمرار النسخة المجمدة |
| TC-15 | أدلة خاصة وتقرير مكتمل | روابط مؤقتة، تقارير دقيقة وإصدارات ثابتة |
| TC-16 | feedback دون consent | لا يدخل مجموعة التدريب |
| TC-17 | quota متزامنة | لا تجاوز ولا double count |
| TC-18 | webhook توقيع صحيح/replay وSSRF | الصحيح يُسلّم؛ replay والوجهة غير الآمنة مرفوضان |
| TC-19 | نص XSS/SQL injection اصطناعي | لا تنفيذ؛ سجلات منقحة |
| TC-20 | استعادة PostgreSQL وفهرسة Elasticsearch | بيانات متسقة وقابلية إعادة البناء |
| TC-21 | رحلة AR/EN من مؤسسة إلى تحليل وتقييم | E2E موثق من واجهة المستخدم |
| TC-22 | تحميل مرجعي ونشر واستعادة | أهداف الأداء والتشغيل PASS وإلا يمنع القبول |

يجب أن تحتوي مصفوفة القبول على جميع FR وNFR، ومسارات تنفيذها ومعرفات اختبارات التحقق ودليل النتيجة. لا تقتصر الاختبارات على الجدول أعلاه، فهو الحد الأدنى.

# 9. مراحل التنفيذ المتتابعة

1. Foundation: monorepo وعقود API وcompose وmigrations وCI. البوابة: كل خدمة جاهزة وتهيئة نظيفة.
2. Identity & tenant isolation: المصادقة وMFA وRBAC والمفاتيح. البوابة: اختبارات العزل والـ token.
3. AI platform: البيانات الموثقة وbaseline وtraining/evaluation والـ worker. البوابة: المقاييس الفعلية والتفسير.
4. URL analysis: normalization والمرجع وadapters الآمنة. البوابة: اختبارات SSRF وpartial.
5. Threat intelligence: ingestion/review/search والتقارير الإقليمية. البوابة: provenance وdedup.
6. Compliance: نسخ الضوابط والتقييم والأدلة والتقارير. البوابة: مصدر موثق وعزل ونتائج صحيحة.
7. Integration: dashboard وquotas/webhooks وfeedback وواجهات AR/EN. البوابة: E2E كامل.
8. Enterprise release: k8s/Terraform والمراقبة والأداء والاستعادة واختبار الأمان. البوابة: مصفوفة قبول كاملة.

لا تُغلق مرحلة حتى تنجح اختبارات قبولها وتُوثق القيود. لا يُنقل الفشل إلى مرحلة لاحقة من دون توثيق وتعديل الخطة.

# 10. تعريف الإنجاز بنسبة 100%

الإنجاز يعني تنفيذ واختبار جميع المتطلبات الإلزامية في نطاق الإصدار 1.0.0، لا ضمان خلو المنتج من كل عيب مستقبلي. الحالات المعتمدة: NOT STARTED، IMPLEMENTED (لم يتحقق بعد)، PASS، FAIL، NOT EXECUTED. النسبة = عدد FR وNFR التي اجتازت كل اختبارات قبولها ÷ إجمالي FR وNFR × 100. لا يُعلن 100% إن بقي اختبار إلزامي غير منفذ أو فاشل، أو إن لم تتحقق إحدى بوابات التسليم.

بوابات التسليم: تشغيل من بيئة نظيفة وفق README؛ اجتياز الاختبارات الوظيفية والسلبية والأمنية الملائمة؛ التحقق من مخرجات الاستخدام الفعلية؛ عدم وجود عيب مانع معروف؛ اكتمال التوثيق؛ أرشيف مصدر قابل لإعادة البناء. لا تُختلق نتائج ولا يُستبدل الاختبار التشغيلي بفحص الصياغة.

# 11. التسليمات

- مستودع الخدمات والواجهة مع Docker images manifests وملفات infra قابلة للتكرار.
- OpenAPI contracts وERD وdata flow وthreat model وmodel card وتقرير تقييم مستقل.
- manifest لمصادر IoC والبيانات والضوابط مع تراخيصها وإصداراتها؛ عينات اصطناعية منفصلة.
- تقارير E2E والأمان والأداء والاستعادة، ودليل المستخدم ومدير المنظمة والتشغيل.
- `README.md` و`docs/SRS.md` و`docs/ARCHITECTURE.md` و`docs/TEST_REPORT.md` و`docs/ACCEPTANCE_MATRIX.md`، مع الإصدارات المثبتة ونتائج الأوامر والقيود.
- أرشيف الإصدار أو tag `v1.0.0`، وسجل التغييرات و`SHA256SUMS`، دون أسرار أو بيانات حقيقية أو ملفات build غير لازمة.

# 12. المراجع التقنية

- وثائق المشروع الأصلية: [API design](https://docs.google.com/document/d/1wOiomLMM3lt8mbPyTuxY7bkBC-iGhMQ1/edit)، PROJECT_SUMMARY.md (مرجع تاريخي في مجلد METRAS)، [Roadmap](https://docs.google.com/document/d/1YtZvsGst9bPscsdc3mLY7oN00pt-vJVO/edit)، [Deployment](https://docs.google.com/document/d/1xY1QngwP3_WIvSAa-YiYis9gACnyB37k/edit).
- FastAPI: https://fastapi.tiangolo.com/ — PostgreSQL: https://www.postgresql.org/docs/ — Next.js: https://nextjs.org/docs
- AraBERT: https://github.com/aub-mind/arabert — OWASP ASVS: https://owasp.org/www-project-application-security-verification-standard/
- NCA: https://nca.gov.sa/ — تُسترجع النسخ الرسمية للضوابط الإماراتية من الجهة المخولة قبل اعتماد الكتالوج.

---
**نهاية الوثيقة.**
