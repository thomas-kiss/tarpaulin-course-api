from flask import Flask, request, jsonify, send_file
from google.cloud import datastore, storage
from google.cloud.exceptions import NotFound
from google.cloud.datastore.query import PropertyFilter

import requests
import json
import uuid
import io
import os

from six.moves.urllib.request import urlopen
from jose import jwt

app = Flask(__name__)
app.secret_key = 'SECRET_KEY'

client = datastore.Client()
storage_client = storage.Client()

DOMAIN = os.environ.get("DOMAIN")
CLIENT_ID = os.environ.get("CLIENT_ID")
CLIENT_SECRET = os.environ.get("CLIENT_SECRET")
GCS_BUCKET = os.environ.get("GCS_BUCKET")

ALGORITHMS = ["RS256"]

USERS = "users"
COURSES = "courses"

ERROR_UNAUTHORIZED = {"Error": "Unauthorized"}
ERROR_FORBIDDEN = {"Error": "You don't have permission on this resource"}
ERROR_BAD_REQUEST = {"Error": "The request body is invalid"}
ERROR_NOT_FOUND = {"Error": "Not found"}
ERROR_INVALID_INSTRUCTOR = {"Error": "The value of instructor_id is invalid"}
ERROR_INVALID_ENROLLMENT = {"Error": "Enrollment data is invalid"}


# This code is adapted from https://auth0.com/docs/quickstart/backend/python/01-authorization?_ga=2.46956069.349333901.1589042886-466012638.1589042885#create-the-jwt-validation-decorator
class AuthError(Exception):
    def __init__(self, error, status_code):
        self.error = error
        self.status_code = status_code


@app.errorhandler(AuthError)
def handle_auth_error(ex):
    response = jsonify(ex.error)
    response.status_code = ex.status_code
    return response


# Verify the JWT in the request's Authorization header
def verify_jwt(request):
    if 'Authorization' in request.headers:
        auth_header = request.headers['Authorization'].split()
        token = auth_header[1]
    else:
        raise AuthError(ERROR_UNAUTHORIZED, 401)
    jsonurl = urlopen("https://" + DOMAIN + "/.well-known/jwks.json")
    jwks = json.loads(jsonurl.read())
    try:
        unverified_header = jwt.get_unverified_header(token)
    except jwt.JWTError:
        raise AuthError(ERROR_UNAUTHORIZED, 401)
    if unverified_header["alg"] == "HS256":
        raise AuthError(ERROR_UNAUTHORIZED, 401)
    rsa_key = {}
    for key in jwks["keys"]:
        if key["kid"] == unverified_header["kid"]:
            rsa_key = {
                "kty": key["kty"],
                "kid": key["kid"],
                "use": key["use"],
                "n": key["n"],
                "e": key["e"]
            }
    if rsa_key:
        try:
            payload = jwt.decode(
                token,
                rsa_key,
                algorithms=ALGORITHMS,
                audience=CLIENT_ID,
                issuer="https://" + DOMAIN + "/"
            )
        except jwt.ExpiredSignatureError:
            raise AuthError(ERROR_UNAUTHORIZED, 401)
        except jwt.JWTClaimsError:
            raise AuthError(ERROR_UNAUTHORIZED, 401)
        except Exception:
            raise AuthError(ERROR_UNAUTHORIZED, 401)
        return payload
    else:
        raise AuthError(ERROR_UNAUTHORIZED, 401)


def self_url(path):
    base = request.url_root.rstrip("/")
    return f"{base}{path}"


def get_user_by_id(user_id):
    key = client.key(USERS, user_id)
    return client.get(key)


def get_user_by_sub(sub):
    query = client.query(kind=USERS)
    query.add_filter(filter=PropertyFilter("sub", "=", sub))
    results = list(query.fetch(limit=1))
    return results[0] if results else None


def get_course_by_id(course_id):
    key = client.key(COURSES, course_id)
    return client.get(key)


def format_user(user, detailed=False):
    result = {
        "id": user.key.id,
        "role": user["role"],
        "sub": user["sub"],
    }
    if not detailed:
        return result
    if user.get("avatar_gcs_name"):
        result["avatar_url"] = self_url(f"/users/{user.key.id}/avatar")
    if user["role"] == "instructor":
        query = client.query(kind=COURSES)
        query.add_filter(filter=PropertyFilter("instructor_id", "=", user.key.id))
        result["courses"] = [self_url(f"/courses/{course.key.id}") for course in query.fetch()]
    elif user["role"] == "student":
        query = client.query(kind=COURSES)
        query.add_filter(filter=PropertyFilter("students", "=", user.key.id))
        result["courses"] = [self_url(f"/courses/{course.key.id}") for course in query.fetch()]
    return result


def format_course(course):
    return {
        "id": course.key.id,
        "subject": course["subject"],
        "number": course["number"],
        "title": course["title"],
        "term": course["term"],
        "instructor_id": course["instructor_id"],
        "self": self_url(f"/courses/{course.key.id}"),
    }


# API root / landing info
@app.route('/', methods=['GET'])
def index():
    return jsonify({
        "name": "Tarpaulin Course Management API",
        "repo": "https://github.com/thomas-kiss/tarpaulin-course-api",
        "endpoints": {
            "login": "POST /users/login",
            "courses": "GET /courses",
        },
    }), 200


# User Login
@app.route('/users/login', methods=['POST'])
def user_login():
    content = request.get_json()
    if not content or 'username' not in content or 'password' not in content:
        return jsonify(ERROR_BAD_REQUEST), 400
    body = {
        'grant_type': 'password',
        'username': content['username'],
        'password': content['password'],
        'client_id': CLIENT_ID,
        'client_secret': CLIENT_SECRET,
        'scope': 'openid',
    }
    headers = {'content-type': 'application/json'}
    url = 'https://' + DOMAIN + '/oauth/token'
    r = requests.post(url, json=body, headers=headers)
    if r.status_code != 200:
        return jsonify(ERROR_UNAUTHORIZED), 401
    token = r.json().get('id_token')
    if not token:
        return jsonify(ERROR_UNAUTHORIZED), 401
    return jsonify({"token": token}), 200


# Get all Users
@app.route('/users', methods=['GET'])
def list_users():
    payload = verify_jwt(request)
    requester = get_user_by_sub(payload["sub"])
    if not requester or requester["role"] != "admin":
        return jsonify(ERROR_FORBIDDEN), 403
    all_users = list(client.query(kind=USERS).fetch())
    return jsonify([format_user(u) for u in all_users]), 200


# Get a User
@app.route('/users/<int:user_id>', methods=['GET'])
def get_user(user_id):
    payload = verify_jwt(request)
    requester = get_user_by_sub(payload["sub"])
    target = get_user_by_id(user_id)
    if not target or not requester:
        return jsonify(ERROR_FORBIDDEN), 403
    is_admin = requester["role"] == "admin"
    is_self = requester.key.id == user_id
    if not (is_admin or is_self):
        return jsonify(ERROR_FORBIDDEN), 403
    return jsonify(format_user(target, detailed=True)), 200


# Create/Update a User's Avatar
@app.route('/users/<int:user_id>/avatar', methods=['POST'])
def create_update_avatar(user_id):
    if "file" not in request.files:
        return jsonify(ERROR_BAD_REQUEST), 400
    payload = verify_jwt(request)
    requester = get_user_by_sub(payload["sub"])
    if not requester or requester.key.id != user_id:
        return jsonify(ERROR_FORBIDDEN), 403
    target = get_user_by_id(user_id)
    if target.get("avatar_gcs_name"):
        try:
            bucket = storage_client.get_bucket(GCS_BUCKET)
            blob = bucket.blob(target["avatar_gcs_name"])
            blob.delete()
        except NotFound:
            pass
    file_obj = request.files["file"]
    object_name = f"avatars/{uuid.uuid4().hex}.png"
    bucket = storage_client.get_bucket(GCS_BUCKET)
    blob = bucket.blob(object_name)
    file_obj.seek(0)
    blob.upload_from_file(file_obj)
    target["avatar_gcs_name"] = object_name
    client.put(target)
    return jsonify({"avatar_url": self_url(f"/users/{user_id}/avatar")}), 200


# Get a User's Avatar
@app.route('/users/<int:user_id>/avatar', methods=['GET'])
def get_avatar(user_id):
    payload = verify_jwt(request)
    requester = get_user_by_sub(payload["sub"])
    if not requester or requester.key.id != user_id:
        return jsonify(ERROR_FORBIDDEN), 403
    target = get_user_by_id(user_id)
    if not target or not target.get("avatar_gcs_name"):
        return jsonify(ERROR_NOT_FOUND), 404
    try:
        bucket = storage_client.get_bucket(GCS_BUCKET)
        blob = bucket.blob(target["avatar_gcs_name"])
        file_obj = io.BytesIO()
        blob.download_to_file(file_obj)
        file_obj.seek(0)
    except NotFound:
        return jsonify(ERROR_NOT_FOUND), 404
    return send_file(file_obj, mimetype="image/png"), 200


# Delete a User's Avatar
@app.route('/users/<int:user_id>/avatar', methods=['DELETE'])
def delete_avatar(user_id):
    payload = verify_jwt(request)
    requester = get_user_by_sub(payload["sub"])
    if not requester or requester.key.id != user_id:
        return jsonify(ERROR_FORBIDDEN), 403
    target = get_user_by_id(user_id)
    if not target or not target.get("avatar_gcs_name"):
        return jsonify(ERROR_NOT_FOUND), 404
    try:
        bucket = storage_client.get_bucket(GCS_BUCKET)
        blob = bucket.blob(target["avatar_gcs_name"])
        blob.delete()
    except NotFound:
        return jsonify(ERROR_NOT_FOUND), 404
    target["avatar_gcs_name"] = None
    client.put(target)
    return "", 204


# Create a Course
@app.route('/courses', methods=['POST'])
def create_course():
    body = request.get_json()
    required = {"subject", "number", "title", "term", "instructor_id"}
    if not body or not required.issubset(body.keys()):
        return jsonify(ERROR_BAD_REQUEST), 400
    payload = verify_jwt(request)
    requester = get_user_by_sub(payload["sub"])
    if not requester or requester["role"] != "admin":
        return jsonify(ERROR_FORBIDDEN), 403
    instructor = get_user_by_id(body["instructor_id"])
    if not instructor or instructor["role"] != "instructor":
        return jsonify(ERROR_INVALID_INSTRUCTOR), 409
    new_course = datastore.Entity(key=client.key(COURSES))
    new_course.update({
        "subject": body["subject"],
        "number": body["number"],
        "title": body["title"],
        "term": body["term"],
        "instructor_id": body["instructor_id"],
        "students": [],
    })
    client.put(new_course)
    return jsonify(format_course(new_course)), 201


# Get all Courses
@app.route('/courses', methods=['GET'])
def get_all_courses():
    offset = int(request.args.get("offset", 0))
    limit = int(request.args.get("limit", 3))
    query = client.query(kind=COURSES)
    query.order = ["subject"]
    courses = list(query.fetch(limit=limit, offset=offset))
    return jsonify({
        "courses": [format_course(c) for c in courses],
        "next": self_url(f"/courses?limit=3&offset={offset + 3}"),
    }), 200


# Get a Course
@app.route('/courses/<int:course_id>', methods=['GET'])
def get_course(course_id):
    course = get_course_by_id(course_id)
    if not course:
        return jsonify(ERROR_NOT_FOUND), 404
    return jsonify(format_course(course)), 200


# Update a Course
@app.route('/courses/<int:course_id>', methods=['PATCH'])
def update_course(course_id):
    payload = verify_jwt(request)
    course = get_course_by_id(course_id)
    requester = get_user_by_sub(payload["sub"])
    if not course or not requester or requester["role"] != "admin":
        return jsonify(ERROR_FORBIDDEN), 403
    body = request.get_json() or {}
    if "instructor_id" in body:
        instructor = get_user_by_id(body["instructor_id"])
        if not instructor or instructor["role"] != "instructor":
            return jsonify(ERROR_INVALID_INSTRUCTOR), 409
    for field in {"subject", "number", "title", "term", "instructor_id"}:
        if field in body:
            course[field] = body[field]
    client.put(course)
    return jsonify(format_course(course)), 200


# Delete a Course
@app.route('/courses/<int:course_id>', methods=['DELETE'])
def delete_course(course_id):
    payload = verify_jwt(request)
    course = get_course_by_id(course_id)
    requester = get_user_by_sub(payload["sub"])
    if not course or not requester or requester["role"] != "admin":
        return jsonify(ERROR_FORBIDDEN), 403
    client.delete(client.key(COURSES, course_id))
    return "", 204


# Update Enrollment in a Course
@app.route('/courses/<int:course_id>/students', methods=['PATCH'])
def update_enrollment(course_id):
    payload = verify_jwt(request)
    course = get_course_by_id(course_id)
    requester = get_user_by_sub(payload["sub"])
    if not course or not requester:
        return jsonify(ERROR_FORBIDDEN), 403
    is_admin = requester["role"] == "admin"
    is_instructor = (requester["role"] == "instructor" and
                     requester.key.id == course["instructor_id"])
    if not (is_admin or is_instructor):
        return jsonify(ERROR_FORBIDDEN), 403
    body = request.get_json()
    add_ids = body.get("add", [])
    remove_ids = body.get("remove", [])
    if set(add_ids) & set(remove_ids):
        return jsonify(ERROR_INVALID_ENROLLMENT), 409
    for sid in set(add_ids) | set(remove_ids):
        user = get_user_by_id(sid)
        if not user or user["role"] != "student":
            return jsonify(ERROR_INVALID_ENROLLMENT), 409
    current = set(course.get("students") or [])
    current.update(add_ids)
    current.difference_update(remove_ids)
    course["students"] = list(current)
    client.put(course)
    return "", 200


# Get Enrollment for a Course
@app.route('/courses/<int:course_id>/students', methods=['GET'])
def get_enrollment(course_id):
    payload = verify_jwt(request)
    course = get_course_by_id(course_id)
    requester = get_user_by_sub(payload["sub"])
    if not course or not requester:
        return jsonify(ERROR_FORBIDDEN), 403
    is_admin = requester["role"] == "admin"
    is_instructor = (requester["role"] == "instructor" and
                     requester.key.id == course["instructor_id"])
    if not (is_admin or is_instructor):
        return jsonify(ERROR_FORBIDDEN), 403
    return jsonify(list(course.get("students") or [])), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=8080, debug=True)
