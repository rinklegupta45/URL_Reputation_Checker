import os
import json
from datetime import datetime
from celery import Celery
from api_clients import aggregate_threat_intelligence
from extensions import db
from models import CacheResult, ScanHistory

broker_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'broker')
for d in ['out', 'processed']:
    os.makedirs(os.path.join(broker_dir, d), exist_ok=True)

celery = Celery(
    'tasks',
    broker='filesystem://',
    backend='db+sqlite:///celerydb.sqlite'
)

celery.conf.update(
    broker_transport_options={
        'data_folder_in': os.path.join(broker_dir, 'out'),
        'data_folder_out': os.path.join(broker_dir, 'out'),
        'data_folder_processed': os.path.join(broker_dir, 'processed')
    },
    task_serializer='json',
    accept_content=['json'],
    result_serializer='json',
)

@celery.task(bind=True)
def analyze_url_task(self, url, user_id=None):
    from app import app
    with app.app_context():
        self.update_state(state='PROGRESS', meta={'message': 'Querying threat intelligence APIs...'})
        result = aggregate_threat_intelligence(url)
        
        if result.get('status') == 'success':
            cache_entry = CacheResult.query.filter_by(url=url).first()
            if cache_entry:
                cache_entry.result_json = json.dumps(result)
                cache_entry.timestamp = datetime.utcnow()
            else:
                new_cache = CacheResult(url=url, result_json=json.dumps(result))
                db.session.add(new_cache)
                
            scan_record = ScanHistory(
                user_id=user_id,
                url=url,
                risk_level=result.get('risk_level', 'Unknown'),
                score=result.get('score', 0)
            )
            scan_record.set_threat_indicators(result.get('threat_indicators', []))
            db.session.add(scan_record)
            db.session.commit()
            
        return result
